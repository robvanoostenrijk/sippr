//! CIDR allow-list matching, built on `ipnet::IpNet`.
//!
//! Parsing (`"10.0.0.0/8".parse::<Cidr>()`), matching (`contains`) and
//! Display all come from ipnet; this module only adds the list-level
//! helper used by the SIP engines.

use std::net::IpAddr;

pub use ipnet::IpNet as Cidr;

/// `true` when `list` is empty (allow any) or contains a net matching `addr`.
pub fn allowed(list: &[Cidr], addr: IpAddr) -> bool {
    list.is_empty() || list.iter().any(|net| net.contains(&addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> Cidr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_and_roundtrips() {
        let c: Cidr = "10.0.0.0/8".parse().unwrap();
        assert_eq!(c.to_string(), "10.0.0.0/8");
        assert!("10.0.0.0".parse::<Cidr>().is_err()); // missing /prefix
        assert!("10.0.0.0/33".parse::<Cidr>().is_err()); // prefix > 32
        assert!("nope/8".parse::<Cidr>().is_err());
    }

    #[test]
    fn empty_list_allows_any() {
        assert!(allowed(&[], "203.0.113.1".parse().unwrap()));
        assert!(allowed(&[], "fe80::1".parse().unwrap()));
    }

    #[test]
    fn matches_within_and_outside() {
        let list = vec![net("10.0.0.0/8"), net("192.168.0.0/16")];
        assert!(allowed(&list, "10.1.2.3".parse().unwrap()));
        assert!(allowed(&list, "192.168.255.254".parse().unwrap()));
        assert!(!allowed(&list, "192.169.0.1".parse().unwrap())); // just outside /16
        assert!(!allowed(&list, "172.16.0.1".parse().unwrap()));
    }

    #[test]
    fn boundary_addresses() {
        let list = vec![net("192.168.0.0/16")];
        assert!(allowed(&list, "192.168.0.0".parse().unwrap())); // network addr
        assert!(allowed(&list, "192.168.255.255".parse().unwrap())); // broadcast
        assert!(!allowed(&list, "192.167.255.255".parse().unwrap())); // just below /16
        assert!(!allowed(&list, "192.169.0.0".parse().unwrap())); // just above /16
    }

    #[test]
    fn zero_prefix_matches_all_of_family() {
        let list = vec![net("0.0.0.0/0")];
        assert!(allowed(&list, "8.8.8.8".parse().unwrap()));
        assert!(!allowed(&list, "fd00::1".parse().unwrap())); // v6 not matched by v4
        let l6 = vec![net("::/0")];
        assert!(allowed(&l6, "fd00::1".parse().unwrap()));
        // Matching is by address family: a v6 net does not match a v4 addr.
        assert!(!allowed(&l6, "8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn ipv6_lists() {
        let list = vec![net("fd00::/8")];
        assert!(allowed(&list, "fd12::1".parse().unwrap()));
        assert!(!allowed(&list, "2001:db8::1".parse().unwrap()));
        let l2 = vec![net("2001:db8::/32")];
        assert!(allowed(&l2, "2001:db8:ffff::1".parse().unwrap()));
        assert!(!allowed(&l2, "2001:db9::1".parse().unwrap()));
    }
}
