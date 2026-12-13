//! Per-call RTP/RTCP relay state.
//!
//! Each call holds an even RTP port `p` and the RTCP port `p + 1`. Each port
//! is bound on **two sockets**: one on the public interface address, one on
//! the private interface address. A datagram received on the private socket
//! leaves through the public socket toward the far side and vice versa, so
//! the receiving socket alone tells the direction, and every packet leaves
//! with exactly the source address the SDP advertised on that side.
//!
//! Each leg's peer is seeded from that side's SDP media descriptor
//! (`c=`/`m=`, and `a=rtcp:` or `port + 1` for RTCP), so media can flow
//! before the peer's first packet. The first packet a leg receives latches
//! its peer (correcting a NAT-rewritten source), gated by the side's CIDR
//! allow-list; afterwards packets from any other source are dropped (RTP
//! injection guard). A changed SDP seed (e.g. a re-INVITE) re-opens the
//! latch. Datagrams are forwarded verbatim, with no parsing and no buffering.
//!
//! This module holds plain data: the engine's event loop owns the [`Relay`],
//! polls its sockets and calls [`Relay::relay`].

use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use anyhow::Result;
use tokio::net::UdpSocket;

use crate::config::Dscp;
use crate::net::{
    cidr::{self, Cidr},
    socket::{self, Side},
};

/// Idle timeout: no accepted RTP or RTCP for this long ends the call's relay.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// One side of a channel: its media peer.
#[derive(Debug, Default)]
pub struct Leg {
    addr: Option<SocketAddr>,
    /// Set once a packet has confirmed `addr`; the SDP seed alone does not.
    latched: bool,
}

impl Leg {
    #[cfg(test)]
    pub fn addr(&self) -> Option<SocketAddr> {
        self.addr
    }

    /// `true` once a packet has confirmed the peer address.
    #[cfg(test)]
    pub fn latched(&self) -> bool {
        self.latched
    }

    /// Point the leg at a newly SDP-declared address and re-open the latch, so
    /// the next packet may correct it. Re-seeding the current address (e.g. a
    /// retransmitted INVITE) is a no-op; addresses outside `allowed` are
    /// ignored.
    pub fn seed(&mut self, addr: SocketAddr, allowed: &[Cidr]) {
        if self.addr != Some(addr) && cidr::allowed(allowed, addr.ip()) {
            *self = Leg {
                addr: Some(addr),
                latched: false,
            };
        }
    }

    /// Accept a packet from `src`: the known peer, or — until latched — any
    /// source in `allowed`, which then becomes the peer.
    fn accept(&mut self, src: SocketAddr, allowed: &[Cidr]) -> bool {
        if self.addr != Some(src) {
            if self.latched || !cidr::allowed(allowed, src.ip()) {
                return false;
            }
            self.addr = Some(src);
        }
        self.latched = true;
        true
    }
}

/// One media port (RTP or RTCP): the far-side and phone-side legs and the
/// socket each is reached through.
pub struct Channel {
    /// Far side (SBC / remote media), reached via `public_sock`.
    pub public: Leg,
    /// The phone, reached via `private_sock`.
    pub private: Leg,
    public_sock: UdpSocket,
    private_sock: UdpSocket,
}

impl Channel {
    fn open(port: u16, public: IpAddr, private: IpAddr, dscp: Option<Dscp>) -> Result<Self> {
        Ok(Self {
            public: Leg::default(),
            private: Leg::default(),
            public_sock: socket::bind_udp(SocketAddr::new(public, port), dscp, false)?,
            private_sock: socket::bind_udp(SocketAddr::new(private, port), dscp, false)?,
        })
    }

    /// Mutable access to `side`'s leg.
    pub fn leg_mut(&mut self, side: Side) -> &mut Leg {
        match side {
            Side::Public => &mut self.public,
            Side::Private => &mut self.private,
        }
    }
}

/// The media relay of one call: RTP on an even port, RTCP on the next.
pub struct Relay {
    pub rtp: Channel,
    pub rtcp: Channel,
    last_rtp: Instant,
}

impl Relay {
    /// Bind the call's four sockets: RTP on `port`, RTCP on `port + 1`, each
    /// on both interface addresses.
    pub fn open(port: u16, public: IpAddr, private: IpAddr, dscp: Option<Dscp>) -> Result<Self> {
        Ok(Self {
            rtp: Channel::open(port, public, private, dscp)?,
            rtcp: Channel::open(port + 1, public, private, dscp)?,
            last_rtp: Instant::now(),
        })
    }

    /// When the relay ends for lack of RTP.
    pub fn idle_deadline(&self) -> Instant {
        self.last_rtp + IDLE_TIMEOUT
    }

    /// The call's sockets as `(is_rtcp, side, socket)`.
    pub fn sockets(&self) -> impl Iterator<Item = (bool, Side, &UdpSocket)> {
        [(false, &self.rtp), (true, &self.rtcp)]
            .into_iter()
            .flat_map(|(rtcp, ch)| {
                [
                    (rtcp, Side::Public, &ch.public_sock),
                    (rtcp, Side::Private, &ch.private_sock),
                ]
            })
    }

    /// Relay `pkt`, received from `src` on `from`'s socket of the RTP or RTCP
    /// channel, out of the opposite socket toward that side's peer.
    /// `allowed` gates the sending side's source.
    pub fn relay(
        &mut self,
        rtcp: bool,
        from: Side,
        pkt: &[u8],
        src: SocketAddr,
        allowed: &[Cidr],
        now: Instant,
    ) {
        let ch = if rtcp { &mut self.rtcp } else { &mut self.rtp };
        let (leg, peer, out) = match from {
            Side::Public => (&mut ch.public, &ch.private, &ch.private_sock),
            Side::Private => (&mut ch.private, &ch.public, &ch.public_sock),
        };
        if !leg.accept(src, allowed) {
            return;
        }
        if let Some(dst) = peer.addr {
            // A full socket buffer drops the datagram, as the network might.
            let _ = out.try_send_to(pkt, dst);
        }
        self.last_rtp = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn first_packet_latches_then_guards() {
        let mut leg = Leg::default();
        leg.seed(addr("10.0.0.1:4000"), &[]);
        assert!(!leg.latched());
        // A NAT-rewritten source corrects the seed and latches.
        assert!(leg.accept(addr("10.0.0.1:5000"), &[]));
        assert_eq!(leg.addr(), Some(addr("10.0.0.1:5000")));
        assert!(leg.latched());
        // Third parties are refused once latched.
        assert!(!leg.accept(addr("10.0.0.9:5000"), &[]));
        // Re-seeding the latched address keeps the latch; a new one re-opens it.
        leg.seed(addr("10.0.0.1:5000"), &[]);
        assert!(leg.latched());
        leg.seed(addr("10.0.0.2:6000"), &[]);
        assert!(!leg.latched());
        assert!(leg.accept(addr("10.0.0.3:6000"), &[]));
        assert_eq!(leg.addr(), Some(addr("10.0.0.3:6000")));
    }

    #[test]
    fn allow_list_gates_seed_and_latch() {
        let allowed = ["192.168.0.0/16".parse().unwrap()];
        let mut leg = Leg::default();
        leg.seed(addr("203.0.113.7:4000"), &allowed);
        assert_eq!(leg.addr(), None);
        assert!(!leg.accept(addr("203.0.113.7:4000"), &allowed));
        assert!(leg.accept(addr("192.168.1.2:4000"), &allowed));
    }

    #[tokio::test]
    async fn rtcp_updates_idle_deadline() {
        let mut call = Relay::open(
            7070,
            "127.0.0.1".parse().unwrap(),
            "127.0.0.2".parse().unwrap(),
            None,
        )
        .unwrap();
        let before = call.idle_deadline();
        let later = Instant::now() + Duration::from_secs(10);
        call.relay(
            true,
            Side::Private,
            b"rtcp",
            addr("10.0.0.1:7071"),
            &[],
            later,
        );
        assert_eq!(call.idle_deadline(), later + IDLE_TIMEOUT);
        assert!(call.idle_deadline() > before);
    }
}
