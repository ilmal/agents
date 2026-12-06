//! Where the fetcher may connect. Every rule is a refusal made before a socket
//! opens, and none can be relaxed outside `cfg(test)`.
//!
//! A host literal is only ever judged after it has been parsed into an
//! address, so `127.1`, `2130706433`, `0x7f000001` and `[::ffff:7f00:1]` are
//! all the same refusal as `127.0.0.1`. A host name is resolved here, once,
//! and every address in the answer must be public; the connection is then
//! made to that pinned address, so a second lookup cannot return something
//! else.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use url::{Host, Url};

use crate::error::FetchError;

const MAX_URL_BYTES: usize = 2048;
const MAX_ADDRS: usize = 8;
const PORTS: [u16; 2] = [80, 443];
const DENIED_TLDS: [&str; 5] = ["localhost", "local", "internal", "svc", "arpa"];

#[allow(clippy::ip_constant, clippy::redundant_pattern_matching)]
const BLOCKED_V4: [(Ipv4Addr, u32); 15] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

// IPv6 is an allowlist: global unicast only, minus the special-purpose blocks inside it.
#[allow(clippy::ip_constant)]
const GLOBAL_V6: (Ipv6Addr, u32) = (Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);
const NOT_GLOBAL_V6: [(Ipv6Addr, u32); 4] = [
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];

fn in_v4(ip: Ipv4Addr, (net, prefix): (Ipv4Addr, u32)) -> bool {
    let mask = u32::MAX << 32_u32.saturating_sub(prefix);
    u32::from(ip) & mask == u32::from(net) & mask
}

fn in_v6(ip: Ipv6Addr, (net, prefix): (Ipv6Addr, u32)) -> bool {
    let shift = 128 - prefix;
    ip.to_bits().checked_shr(shift) == net.to_bits().checked_shr(shift)
}

/// The IPv4 address a mapped or translated IPv6 address names, if it names one.
fn embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let b = v6.to_bits();
    // NAT64 prefixes (RFC 6052 `64:ff9b::/96`, RFC 8215 `64:ff9b:1::/48`): the
    // IPv4 address is the low 32 bits and the bits between are zero.
    let high = b >> 80;
    let nat64 = matches!(high, 0x0064_ff9b_0000 | 0x0064_ff9b_0001);
    if nat64 && (b >> 32).trailing_zeros() >= 48 {
        return Some(Ipv4Addr::from(u32::try_from(b & 0xffff_ffff).unwrap_or(0)));
    }
    None
}

/// Whether the address is on the public internet. An IPv6 address that carries
/// an IPv4 one (mapped, NAT64, or the deprecated IPv4-compatible form) is
/// judged as the IPv4 address it carries.
pub(crate) fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !BLOCKED_V4.iter().any(|&b| in_v4(v4, b)),
        IpAddr::V6(v6) => {
            // The deprecated IPv4-compatible form (`::a.b.c.d`) is never a
            // legitimate destination, so it is refused rather than judged by
            // the IPv4 address it embeds.
            if v6.to_ipv4_mapped().is_none() && in_v6(v6, (Ipv6Addr::UNSPECIFIED, 96)) {
                return false;
            }
            if let Some(v4) = embedded_v4(v6) {
                return is_public(IpAddr::V4(v4));
            }
            in_v6(v6, GLOBAL_V6) && !NOT_GLOBAL_V6.iter().any(|&b| in_v6(v6, b))
        }
    }
}

/// The address a socket should be opened to, with a mapped IPv6 form folded to its IPv4.
fn connect_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => embedded_v4(v6).map_or(ip, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

fn name_ok(name: &str) -> bool {
    let name = name.trim_end_matches('.');
    name.contains('.')
        && name.len() <= 253
        && name.rsplit('.').next().is_some_and(|tld| !DENIED_TLDS.contains(&tld))
}

/// The host the URL names, after parsing (never inspection of the raw string).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Dest {
    /// A name to resolve; all of its addresses must be public.
    Name(String),
    /// A literal address, already parsed.
    Addr(IpAddr),
}

/// A URL that passed every check that needs no network.
#[derive(Debug, Clone)]
pub(crate) struct Target {
    pub(crate) url: Url,
    pub(crate) dest: Dest,
    pub(crate) port: u16,
}

#[derive(Debug, Default)]
pub(crate) struct Policy {
    #[cfg(test)]
    injected: Vec<SocketAddr>,
}

impl Policy {
    pub(crate) fn parse(&self, raw: &str) -> Result<Target, FetchError> {
        if raw.len() > MAX_URL_BYTES {
            return Err(FetchError::InvalidUrl("longer than 2048 bytes"));
        }
        if raw.chars().any(char::is_control) {
            return Err(FetchError::InvalidUrl("contains control characters"));
        }
        let url = Url::parse(raw.trim()).map_err(|_| FetchError::InvalidUrl("it cannot be parsed"))?;
        self.check(url)
    }

    pub(crate) fn check(&self, url: Url) -> Result<Target, FetchError> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(FetchError::NotAllowed("only http and https"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(FetchError::NotAllowed("credentials in the URL"));
        }
        let port = url.port_or_known_default().ok_or(FetchError::InvalidUrl("no port"))?;
        if !self.port_ok(port) {
            return Err(FetchError::NotAllowed("only ports 80 and 443"));
        }
        let dest = match url.host() {
            Some(Host::Domain(name)) if name_ok(name) => Dest::Name(name.to_ascii_lowercase()),
            Some(Host::Domain(_)) => return Err(FetchError::NotAllowed("this host name")),
            Some(Host::Ipv4(a)) => Dest::Addr(IpAddr::V4(a)),
            Some(Host::Ipv6(a)) => Dest::Addr(IpAddr::V6(a)),
            None => return Err(FetchError::InvalidUrl("no host")),
        };
        Ok(Target { url, dest, port })
    }

    /// The socket addresses to connect to. One non-public address among the
    /// resolved ones refuses the whole answer; the returned set is exactly
    /// what was checked, so a later lookup cannot substitute another address.
    /// In tests an injected socket may stand in for a non-public address.
    pub(crate) fn pin(&self, target: &Target, resolved: &[IpAddr]) -> Result<Vec<SocketAddr>, FetchError> {
        if resolved.is_empty() {
            return Err(FetchError::DnsFailed);
        }
        let mut out: Vec<SocketAddr> = Vec::new();
        for &ip in resolved {
            let sa = match self.injected(ip, target.port) {
                Some(injected) => injected,
                None if is_public(ip) => SocketAddr::new(connect_ip(ip), target.port),
                None => return Err(FetchError::AddressBlocked),
            };
            if !out.contains(&sa) {
                out.push(sa);
            }
        }
        out.truncate(MAX_ADDRS);
        Ok(out)
    }

    fn port_ok(&self, port: u16) -> bool {
        PORTS.contains(&port) || self.injected_port(port)
    }

    #[cfg(test)]
    pub(crate) fn allowing(addrs: &[SocketAddr]) -> Self {
        Self { injected: addrs.to_vec() }
    }

    #[cfg(test)]
    fn injected(&self, ip: IpAddr, port: u16) -> Option<SocketAddr> {
        self.injected.iter().copied().find(|a| a.ip() == connect_ip(ip) && a.port() == port)
    }

    #[cfg(test)]
    fn injected_port(&self, port: u16) -> bool {
        self.injected.iter().any(|a| a.port() == port)
    }

    #[cfg(not(test))]
    #[allow(clippy::unused_self)]
    fn injected(&self, _: IpAddr, _: u16) -> Option<SocketAddr> {
        None
    }

    #[cfg(not(test))]
    #[allow(clippy::unused_self)]
    fn injected_port(&self, _: u16) -> bool {
        false
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, missing_docs)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn public_addresses_are_public() {
        let public = [
            "1.1.1.1",
            "8.8.8.8",
            "9.255.255.255",
            "11.0.0.1",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.1",
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.1",
            "192.88.98.255",
            "192.88.100.0",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2a00:1450:4001::1",
            "2620:fe::fe",
            "2001:200::1",
            "2003::1",
            "3ffe::1",
            "::ffff:8.8.8.8",
            "::ffff:1.1.1.1",
            "::ffff:0808:0808",
            "64:ff9b:1::8.8.8.8",
        ];
        for s in public {
            assert!(is_public(ip(s)), "{s} should be public");
        }
    }

    #[test]
    fn non_public_addresses_are_refused() {
        let blocked = [
            "0.0.0.0",
            "0.1.2.3",
            "0.255.255.255",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.0",
            "100.100.100.100",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.0.1",
            "169.254.169.254",
            "172.16.0.0",
            "172.31.255.255",
            "192.0.0.0",
            "192.0.0.9",
            "192.0.0.255",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.0.1",
            "192.168.255.255",
            "198.18.0.0",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::2",
            "fe80::1",
            "febf::1",
            "fc00::1",
            "fd00::1",
            "fdff:ffff::1",
            "ff00::",
            "ff02::1",
            "2001::1",
            "2001:1::1",
            "2001:10::1",
            "2001:20::1",
            "2001:db8::1",
            "2001:db8:ffff::1",
            "2002::1",
            "2002:7f00:1::",
            "3fff::1",
            "3fff:fff::1",
            "64:ff9b::1",
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "64:ff9b::c0a8:101",
            "64:ff9b:1::1",
            "100::1",
            "1::1",
            "4000::1",
            "8000::1",
            "e000::1",
            "::ffff:0.0.0.0",
            "::ffff:127.0.0.1",
            "::ffff:7f00:1",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.1",
            "::ffff:169.254.169.254",
            "::ffff:192.168.1.1",
            "::ffff:172.16.0.1",
            "::ffff:255.255.255.255",
            "::127.0.0.1",
            "::10.0.0.1",
            "::8.8.8.8",
            "0:0:0:0:0:ffff:7f00:1",
        ];
        for s in blocked {
            assert!(!is_public(ip(s)), "{s} should be refused");
        }
    }

    fn literal_verdict(raw: &str) -> Result<Vec<SocketAddr>, FetchError> {
        let policy = Policy::default();
        let target = policy.parse(raw)?;
        match target.dest {
            Dest::Addr(a) => policy.pin(&target, &[a]),
            Dest::Name(_) => Err(FetchError::Internal),
        }
    }

    #[test]
    fn every_form_of_a_private_literal_is_refused() {
        let forms = [
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0x7f.1/",
            "http://0x7F.0X0.0.1/",
            "http://0177.0.0.1/",
            "http://0177.1/",
            "http://017700000001/",
            "http://127.1/",
            "http://127.0.1/",
            "http://127.0.0.1./",
            "http://0/",
            "http://0.0.0.0/",
            "http://[::1]/",
            "http://[::]/",
            "http://[0:0:0:0:0:0:0:1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:7f00:1]/",
            "http://[0:0:0:0:0:ffff:7f00:1]/",
            "http://[::127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[::ffff:a00:1]/",
            "http://169.254.169.254/latest/meta-data/",
            "http://2852039166/",
            "http://0xa9fea9fe/",
            "http://[fe80::1]/",
            "http://[fd00::1]/",
            "http://[fc00::1]/",
            "http://[ff02::1]/",
            "http://[64:ff9b::7f00:1]/",
            "http://%31%32%37.0.0.1/",
            "http://127%2e0.0.1/",
            "http://127\u{3002}0\u{3002}0\u{3002}1/",
            "http://\u{ff11}\u{ff12}\u{ff17}.\u{ff10}.\u{ff10}.\u{ff11}/",
            "http://10.0.0.1/",
            "http://192.168.0.1/",
            "http://3232235521/",
            "http://172.16.0.1/",
            "http://100.64.0.1/",
            "https://10.0.0.1:443/",
            "http://0xA.0.0.1/",
        ];
        for raw in forms {
            assert!(literal_verdict(raw).is_err(), "{raw} must be refused");
        }
    }

    #[test]
    fn public_literals_normalise_and_pass() {
        let cases = [
            ("http://8.8.8.8/", "8.8.8.8:80"),
            ("https://1.1.1.1/", "1.1.1.1:443"),
            ("http://134744072/", "8.8.8.8:80"),
            ("http://0x08080808/", "8.8.8.8:80"),
            ("http://8.8.2056/", "8.8.8.8:80"),
            ("http://[2606:4700:4700::1111]/", "[2606:4700:4700::1111]:80"),
            ("http://[::ffff:8.8.8.8]/", "8.8.8.8:80"),
            ("https://[::ffff:808:808]:443/", "8.8.8.8:443"),
            ("http://[64:ff9b::808:808]/", "8.8.8.8:80"),
        ];
        for (raw, want) in cases {
            let got = literal_verdict(raw).unwrap_or_else(|e| panic!("{raw}: {e}"));
            assert_eq!(got, vec![want.parse::<SocketAddr>().unwrap()], "{raw}");
        }
    }

    #[test]
    fn scheme_port_and_userinfo_are_refused() {
        let policy = Policy::default();
        let refused = [
            ("ftp://example.com/", "url_not_allowed"),
            ("file:///etc/passwd", "url_not_allowed"),
            ("gopher://example.com/", "url_not_allowed"),
            ("javascript:alert(1)", "url_not_allowed"),
            ("data:text/plain,hi", "url_not_allowed"),
            ("ws://example.com/", "url_not_allowed"),
            ("http://user@example.com/", "url_not_allowed"),
            ("http://user:pw@example.com/", "url_not_allowed"),
            ("http://:pw@example.com/", "url_not_allowed"),
            ("https://a:b@example.com:443/", "url_not_allowed"),
            ("http://example.com:8080/", "url_not_allowed"),
            ("https://example.com:22/", "url_not_allowed"),
            ("http://example.com:0/", "url_not_allowed"),
            ("http://example.com:65535/", "url_not_allowed"),
            ("example.com", "invalid_url"),
            ("//example.com/", "invalid_url"),
            ("", "invalid_url"),
            ("http://", "invalid_url"),
            ("http://exa mple.com/", "invalid_url"),
            ("http://example.com/\nHost: evil", "invalid_url"),
            ("http://example.com/\u{0}", "invalid_url"),
        ];
        for (raw, kind) in refused {
            match policy.parse(raw) {
                Err(e) => assert_eq!(e.kind(), kind, "{raw}"),
                Ok(t) => panic!("{raw} was accepted as {:?}", t.url.as_str()),
            }
        }
        let long = format!("http://example.com/{}", "a".repeat(2100));
        assert_eq!(policy.parse(&long).unwrap_err().kind(), "invalid_url");
    }

    #[test]
    fn default_and_explicit_web_ports_pass() {
        let policy = Policy::default();
        for raw in ["http://example.com/", "https://example.com/", "http://example.com:80/", "https://example.com:443/x?y=1#z", "https://example.com:80/"] {
            let t = policy.parse(raw).unwrap_or_else(|e| panic!("{raw}: {e}"));
            assert!(PORTS.contains(&t.port), "{raw}");
        }
    }

    #[test]
    fn internal_looking_names_are_refused() {
        let policy = Policy::default();
        let refused = [
            "http://localhost/",
            "http://localhost./",
            "http://LOCALHOST/",
            "http://foo.localhost/",
            "http://printer.local/",
            "http://db.internal/",
            "http://kubernetes.default.svc/",
            "http://searxng-svc.crawl.svc.cluster.local/",
            "http://kubernetes/",
            "http://example/",
            "http://1.0.0.127.in-addr.arpa/",
            "http://router.home.arpa/",
        ];
        for raw in refused {
            assert!(policy.parse(raw).is_err(), "{raw} must be refused");
        }
        let t = policy.parse("http://Example.COM./a").unwrap();
        assert_eq!(t.dest, Dest::Name("example.com.".into()));
    }

    #[test]
    fn one_private_address_refuses_the_whole_answer() {
        let policy = Policy::default();
        let t = policy.parse("https://example.com/").unwrap();
        let mixes: [&[&str]; 6] = [
            &["8.8.8.8", "10.0.0.1"],
            &["10.0.0.1", "8.8.8.8"],
            &["8.8.8.8", "::ffff:169.254.169.254"],
            &["2606:4700:4700::1111", "fd00::1"],
            &["1.1.1.1", "127.0.0.1", "8.8.8.8"],
            &["8.8.8.8", "100.64.0.1"],
        ];
        for mix in mixes {
            let ips: Vec<IpAddr> = mix.iter().map(|s| ip(s)).collect();
            assert_eq!(policy.pin(&t, &ips), Err(FetchError::AddressBlocked), "{mix:?}");
        }
        assert_eq!(policy.pin(&t, &[]), Err(FetchError::DnsFailed));
    }

    #[test]
    fn a_public_answer_is_pinned_with_the_url_port() {
        let policy = Policy::default();
        let t = policy.parse("https://example.com/").unwrap();
        let got = policy.pin(&t, &[ip("8.8.8.8"), ip("2606:4700:4700::1111"), ip("::ffff:1.1.1.1")]).unwrap();
        let want: Vec<SocketAddr> = ["8.8.8.8:443", "[2606:4700:4700::1111]:443", "1.1.1.1:443"].iter().map(|s| s.parse().unwrap()).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn production_policy_has_no_way_to_allow_loopback() {
        let policy = Policy::default();
        let t = policy.parse("http://example.com/").unwrap();
        assert_eq!(policy.pin(&t, &[ip("127.0.0.1")]), Err(FetchError::AddressBlocked));
        assert!(policy.parse("http://127.0.0.1:8080/").is_err());
        assert!(!policy.port_ok(8080));
    }

    #[test]
    fn the_injection_point_admits_only_the_exact_socket_it_was_given() {
        let policy = Policy::allowing(&["127.0.0.1:8080".parse().unwrap()]);
        let t = policy.parse("http://example.com:8080/").unwrap();
        // The injection point is a test-only stand-in for a public address; it
        // never makes a non-public address acceptable.
        assert_eq!(policy.pin(&t, &[ip("127.0.0.1")]).unwrap(), vec!["127.0.0.1:8080".parse::<SocketAddr>().unwrap()]);
        assert_eq!(policy.pin(&t, &[ip("127.0.0.2")]), Err(FetchError::AddressBlocked));
        assert!(policy.parse("http://example.com:8081/").is_err(), "a port outside the injected one is refused at parse");
    }
}
