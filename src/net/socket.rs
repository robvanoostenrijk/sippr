//! UDP socket setup: bind to the address resolved from an interface name
//! (getifaddrs) and set IP_TOS (DSCP).

use std::net::{IpAddr, SocketAddr};

use anyhow::{bail, Context, Result};

use crate::config::Dscp;
use tokio::net::UdpSocket;

/// Which interface a socket faces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Public,
    Private,
}

impl Side {
    pub fn label(self) -> &'static str {
        match self {
            Side::Public => "public",
            Side::Private => "private",
        }
    }
}

/// Resolve the first IPv4 address assigned to interface `name` via
/// getifaddrs(). The listen address is *not* configured: it
/// follows the interface at runtime and is re-resolved on SIGHUP.
pub fn interface_ipv4(name: &str) -> Result<IpAddr> {
    let ifaces = if_addrs::get_if_addrs().context("getifaddrs")?;
    for iface in &ifaces {
        if iface.name == name {
            if let if_addrs::IfAddr::V4(v4) = &iface.addr {
                return Ok(IpAddr::V4(v4.ip));
            }
        }
    }
    let mut found: Vec<String> = ifaces
        .iter()
        .filter_map(|i| match &i.addr {
            if_addrs::IfAddr::V4(v4) => Some(format!("{} ({})", i.name, v4.ip)),
            _ => None,
        })
        .collect();
    found.dedup();
    let found = if found.is_empty() {
        "none".to_string()
    } else {
        found.join(", ")
    };
    bail!("interface {name:?} not found or has no IPv4 address; interfaces with IPv4: {found}")
}

/// Resolve `host:port` (IP literal or DNS name) to every address it names,
/// IPv4 first, in resolver order and without duplicates: an SBC published
/// under several A records is failed over across all of them.
pub async fn resolve(hostport: &str) -> Result<Vec<SocketAddr>> {
    if let Ok(addr) = hostport.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    let mut addrs: Vec<SocketAddr> = Vec::new();
    for a in tokio::net::lookup_host(hostport)
        .await
        .with_context(|| format!("resolving {hostport:?}"))?
    {
        if !addrs.contains(&a) {
            addrs.push(a);
        }
    }
    addrs.sort_by_key(|a| !a.is_ipv4()); // stable: keeps resolver order
    if addrs.is_empty() {
        anyhow::bail!("{hostport:?} resolved to no addresses");
    }
    Ok(addrs)
}

/// Set IP_TOS / IPV6_TCLASS from `dscp` (0 when `None`) on an already-bound socket.
pub fn set_dscp(sock: &UdpSocket, dscp: Option<Dscp>) -> Result<()> {
    let tos = dscp.map_or(0, Dscp::tos);
    let r = socket2::SockRef::from(sock);
    if sock.local_addr()?.is_ipv4() {
        r.set_tos_v4(tos)?;
    } else {
        r.set_tclass_v6(tos)?;
    }
    Ok(())
}

/// Bind a UDP socket to `bind`, optionally marking IP_TOS/IPV6_TCLASS = `dscp << 2`.
/// `reuse` sets `SO_REUSEADDR` (SIP sockets, re-bound on SIGHUP while the old
/// one is still open); RTP sockets leave it off so a port clash fails loudly.
pub fn bind_udp(bind: SocketAddr, dscp: Option<Dscp>, reuse: bool) -> Result<UdpSocket> {
    let sock = make_udp(bind, dscp, reuse)?;
    Ok(UdpSocket::from_std(std::net::UdpSocket::from(sock))?)
}

fn make_udp(bind: SocketAddr, dscp: Option<Dscp>, reuse: bool) -> Result<socket2::Socket> {
    let sock = socket2::Socket::new(
        socket2::Domain::for_address(bind),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .with_context(|| format!("creating UDP socket for {bind}"))?;
    sock.set_reuse_address(reuse)?;
    if let Some(d) = dscp {
        if bind.is_ipv4() {
            sock.set_tos_v4(d.tos())?;
        } else {
            sock.set_tclass_v6(d.tos())?;
        }
    }
    sock.bind(&bind.into())
        .with_context(|| format!("binding {bind}"))?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dscp(v: u8) -> Dscp {
        toml::Value::Integer(v.into()).try_into().unwrap()
    }

    #[test]
    fn bind_sets_ip_tos_from_dscp() {
        let sock = make_udp("127.0.0.1:0".parse().unwrap(), Some(dscp(46)), false).unwrap();
        assert_eq!(sock.tos_v4().unwrap(), 46u32 << 2);
    }

    #[test]
    fn bind_without_dscp_leaves_tos_zero() {
        let sock = make_udp("127.0.0.1:0".parse().unwrap(), None, false).unwrap();
        assert_eq!(sock.tos_v4().unwrap(), 0);
    }

    #[tokio::test]
    async fn bind_udp_returns_usable_socket() {
        let sock = bind_udp("127.0.0.1:0".parse().unwrap(), Some(dscp(24)), true).unwrap();
        assert!(sock.local_addr().is_ok());
    }

    #[test]
    fn resolves_loopback_interface() {
        // "lo" on Linux, "lo0" on FreeBSD.
        let found = ["lo", "lo0"].iter().find_map(|n| interface_ipv4(n).ok());
        assert!(found.is_some(), "no loopback interface found");
    }

    #[tokio::test]
    async fn resolves_literal_and_localhost() {
        assert_eq!(
            resolve("127.0.0.1:5060").await.unwrap(),
            vec!["127.0.0.1:5060".parse().unwrap()]
        );
        let local = resolve("localhost:5060").await.unwrap();
        assert!(local.iter().all(|a| a.port() == 5060));
        assert!(local[0].is_ipv4(), "{local:?}");
    }

    #[test]
    fn unknown_interface_errors() {
        let err = interface_ipv4("no-such-iface-xyz").unwrap_err().to_string();
        // The error lists what exists, so a wrong name is easy to fix.
        assert!(err.contains("interfaces with IPv4:"), "{err}");
        assert!(err.contains("127.0.0.1"), "{err}");
    }
}
