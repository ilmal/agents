//! Who may use a door, decided from the network the request came from.
//!
//! The peer of the TCP connection is the client, unless the peer is a
//! trusted reverse proxy: then the client is the last entry of the
//! `X-Forwarded-For` header, the one the proxy itself wrote. Entries to its
//! left are client-supplied and never believed. Both lists are deployment
//! config; empty means nobody is allowed and no proxy is believed.

use std::net::IpAddr;

use ipnet::IpNet;

/// A CIDR list that did not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{entry}: {reason}")]
pub struct CidrError {
    /// The offending entry.
    pub entry: String,
    /// What was wrong with it.
    pub reason: String,
}

/// Which networks are allowed, and which proxies' `X-Forwarded-For` to believe.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Networks {
    allowed: Vec<IpNet>,
    proxies: Vec<IpNet>,
}

impl Networks {
    /// From already-parsed lists.
    #[must_use]
    pub fn new(allowed: Vec<IpNet>, proxies: Vec<IpNet>) -> Self {
        Self { allowed, proxies }
    }

    /// From two comma-separated CIDR lists, as found in environment variables.
    pub fn parse(allowed: &str, proxies: &str) -> Result<Self, CidrError> {
        Ok(Self::new(parse_cidrs(allowed)?, parse_cidrs(proxies)?))
    }

    /// How many allowed networks there are.
    #[must_use]
    pub fn allowed_len(&self) -> usize {
        self.allowed.len()
    }

    /// How many trusted proxy ranges there are.
    #[must_use]
    pub fn proxies_len(&self) -> usize {
        self.proxies.len()
    }

    /// The client's address. `forwarded_for` is the value of the last
    /// `X-Forwarded-For` header line, if any; it is only read when `peer` is
    /// a trusted proxy, and only its rightmost entry counts. A missing or
    /// unparseable entry leaves the proxy itself as the client.
    #[must_use]
    pub fn client(&self, peer: IpAddr, forwarded_for: Option<&str>) -> IpAddr {
        if !contains(&self.proxies, peer) {
            return peer;
        }
        forwarded_for
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(peer)
    }

    /// Whether the client behind `peer` is in an allowed network.
    #[must_use]
    pub fn allows(&self, peer: IpAddr, forwarded_for: Option<&str>) -> bool {
        contains(&self.allowed, self.client(peer, forwarded_for))
    }
}

/// Whether `ip` is in any of `nets`; an IPv4-mapped IPv6 address counts as its IPv4 form.
#[must_use]
pub fn contains(nets: &[IpNet], ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    };
    nets.iter().any(|n| n.contains(&ip))
}

/// Parse a comma-separated CIDR list. Blank entries are skipped; an empty
/// string is an empty list.
pub fn parse_cidrs(raw: &str) -> Result<Vec<IpNet>, CidrError> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<IpNet>().map_err(|e| CidrError { entry: s.to_owned(), reason: e.to_string() }))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets() -> Networks {
        Networks::parse("198.51.100.0/24, 2001:db8:a::/48", "192.0.2.1/32").unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_direct_peer_is_judged_by_its_own_address() {
        assert!(nets().allows(ip("198.51.100.7"), None));
        assert!(!nets().allows(ip("203.0.113.9"), None));
        assert!(nets().allows(ip("2001:db8:a::5"), None));
        assert!(!nets().allows(ip("2001:db8:b::5"), None));
    }

    #[test]
    fn defaults_trust_nobody() {
        let none = Networks::default();
        assert!(!none.allows(ip("198.51.100.7"), Some("198.51.100.7")));
        assert!(!Networks::parse("", "").unwrap().allows(ip("127.0.0.1"), None));
    }

    #[test]
    fn forwarded_for_is_ignored_from_untrusted_peers() {
        assert!(!nets().allows(ip("203.0.113.9"), Some("198.51.100.7")));
        assert_eq!(nets().client(ip("203.0.113.9"), Some("198.51.100.7")), ip("203.0.113.9"));
    }

    #[test]
    fn a_trusted_proxy_forwards_the_client() {
        assert!(nets().allows(ip("192.0.2.1"), Some("198.51.100.7")));
        assert!(!nets().allows(ip("192.0.2.1"), Some("203.0.113.9")));
        assert_eq!(nets().client(ip("192.0.2.1"), Some("2001:db8:a::9")), ip("2001:db8:a::9"));
    }

    #[test]
    fn only_the_rightmost_forwarded_entry_counts() {
        // A client-supplied prefix must not win over what the proxy appended.
        assert!(!nets().allows(ip("192.0.2.1"), Some("198.51.100.7, 203.0.113.9")));
        assert!(nets().allows(ip("192.0.2.1"), Some("203.0.113.9, 198.51.100.7")));
        assert!(nets().allows(ip("192.0.2.1"), Some("203.0.113.9,198.51.100.7")));
    }

    #[test]
    fn a_proxy_without_a_usable_header_is_just_the_proxy() {
        assert_eq!(nets().client(ip("192.0.2.1"), None), ip("192.0.2.1"));
        for junk in ["", "nonsense", "198.51.100.7:4000", "198.51.100.7,", "198.51.100.7, "] {
            assert_eq!(nets().client(ip("192.0.2.1"), Some(junk)), ip("192.0.2.1"), "{junk:?}");
        }
        assert!(!nets().allows(ip("192.0.2.1"), None));
    }

    #[test]
    fn a_trusted_proxy_that_is_itself_allowed_is_the_operators_choice() {
        let n = Networks::parse("192.0.2.1/32", "192.0.2.1/32").unwrap();
        assert!(n.allows(ip("192.0.2.1"), None));
    }

    #[test]
    fn mapped_v6_matches_v4_ranges() {
        assert!(nets().allows(ip("::ffff:198.51.100.7"), None));
        assert!(nets().allows(ip("192.0.2.1"), Some("::ffff:198.51.100.7")));
        let proxied = Networks::parse("198.51.100.0/24", "192.0.2.1/32").unwrap();
        assert!(proxied.allows(ip("::ffff:192.0.2.1"), Some("198.51.100.7")));
    }

    #[test]
    fn bad_cidrs_are_an_error_naming_the_entry() {
        let e = parse_cidrs("198.51.100.0/24, nonsense").unwrap_err();
        assert_eq!(e.entry, "nonsense");
        assert!(Networks::parse("", "10.0.0.0/33").is_err());
        assert_eq!(parse_cidrs("").unwrap().len(), 0);
        assert_eq!(parse_cidrs(" , ,").unwrap().len(), 0);
    }

    #[test]
    fn counts_are_reported_without_the_values() {
        assert_eq!((nets().allowed_len(), nets().proxies_len()), (2, 1));
    }
}
