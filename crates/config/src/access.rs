//! IP access rules (`access = ["allow 10.0.0.0/8", "deny all"]`), like
//! nginx's `allow` / `deny`: tried in order, the first rule that matches the
//! client address decides; a client no rule matches is allowed.

use std::net::IpAddr;

/// An address range: `all`, a single address, or `addr/prefix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    pub fn parse(text: &str) -> Result<Self, String> {
        let bad = || format!("{text:?} is not an IP address, CIDR range or `all`");
        if text == "all" {
            // Matches both families; see `contains`.
            return Ok(Self { addr: IpAddr::from([0u8; 4]), prefix: 0 });
        }
        let (addr, prefix) = match text.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (text, None),
        };
        let addr: IpAddr = addr.parse().map_err(|_| bad())?;
        let addr = canonical(addr);
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p.parse::<u8>().ok().filter(|p| *p <= max).ok_or_else(bad)?,
            None => max,
        };
        if prefix == 0 {
            return Err(format!("{text:?}: use `all` for every address"));
        }
        if masked(addr, prefix) != addr {
            return Err(format!(
                "{text:?} has host bits set; did you mean {}/{prefix}?",
                masked(addr, prefix)
            ));
        }
        Ok(Self { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        if self.prefix == 0 {
            return true;
        }
        let ip = canonical(ip);
        ip.is_ipv4() == self.addr.is_ipv4() && masked(ip, self.prefix) == self.addr
    }
}

/// IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`, seen on dual-stack
/// listeners) are treated as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

fn masked(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V4((u32::from(v4) & mask).into())
        }
        IpAddr::V6(v6) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V6((u128::from(v6) & mask).into())
        }
    }
}

/// One `allow ...` / `deny ...` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpRule {
    pub allow: bool,
    pub net: IpNet,
}

/// Parsed `access` rules of a route.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessRules {
    rules: Vec<IpRule>,
}

impl AccessRules {
    pub fn parse(lines: &[String]) -> Result<Self, String> {
        let mut rules = Vec::with_capacity(lines.len());
        for line in lines {
            let mut words = line.split_whitespace();
            let allow = match words.next() {
                Some("allow") => true,
                Some("deny") => false,
                _ => return Err(format!("access rule {line:?} must start with `allow` or `deny`")),
            };
            let (Some(net), None) = (words.next(), words.next()) else {
                return Err(format!(
                    "access rule {line:?} must be `allow <range>` or `deny <range>`"
                ));
            };
            let net = IpNet::parse(net).map_err(|e| format!("access rule {line:?}: {e}"))?;
            rules.push(IpRule { allow, net });
        }
        Ok(Self { rules })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Whether `ip` may use the route.
    pub fn allows(&self, ip: IpAddr) -> bool {
        self.rules.iter().find(|r| r.net.contains(ip)).is_none_or(|r| r.allow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(lines: &[&str]) -> AccessRules {
        AccessRules::parse(&lines.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn first_match_wins() {
        let r = rules(&["deny 10.0.0.13", "allow 10.0.0.0/8", "allow 2001:db8::/32", "deny all"]);
        assert!(r.allows(ip("10.1.2.3")));
        assert!(!r.allows(ip("10.0.0.13")));
        assert!(!r.allows(ip("192.168.1.1")));
        assert!(r.allows(ip("2001:db8::1")));
        assert!(!r.allows(ip("2001:db9::1")));
        // IPv4-mapped IPv6 counts as IPv4.
        assert!(r.allows(ip("::ffff:10.1.2.3")));
        assert!(!r.allows(ip("::ffff:10.0.0.13")));
        // No rule matching: allowed.
        assert!(rules(&["deny 1.2.3.4"]).allows(ip("5.6.7.8")));
        assert!(rules(&[]).allows(ip("5.6.7.8")));
    }

    #[test]
    fn rejects_bad_rules() {
        let err = |l: &str| AccessRules::parse(&[l.to_owned()]).unwrap_err();
        assert!(err("permit all").contains("must start"));
        assert!(err("allow").contains("must be"));
        assert!(err("allow 1.2.3.4 5.6.7.8").contains("must be"));
        assert!(err("allow 1.2.3").contains("not an IP"));
        assert!(err("allow 1.2.3.4/33").contains("not an IP"));
        assert!(err("allow 10.0.0.1/8").contains("did you mean 10.0.0.0/8"));
        assert!(err("deny 0.0.0.0/0").contains("use `all`"));
    }
}
