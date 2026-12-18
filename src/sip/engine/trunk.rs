//! The SIP trunk: sippr's own registration with the provider's SBC.
//!
//! sippr registers `sip:<username>@<domain>` with Contact
//! `<sip:<username>@<public ip:port>>`, answering the registrar's digest
//! challenge with the configured credentials. A `2xx` pins the SBC address
//! that answered (calls go there first) and schedules a refresh at 80 % of
//! the granted lifetime. A failure or silence on every SBC address retries
//! with backoff (30 s doubling to 5 min); a registration that lapses
//! meanwhile makes outgoing calls fail with `503` until the next success.

use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use log::{debug, info, warn};

use super::*;
use crate::sip::{
    digest::Challenge,
    message::{Headers, SipContact, SipVia},
    util,
};
use sip_header::HeaderParse;

const BACKOFF_MIN: Duration = Duration::from_secs(30);
const BACKOFF_MAX: Duration = Duration::from_secs(300);

/// A digest challenge being answered, with its nonce count.
pub struct AuthState {
    header: &'static str,
    challenge: Challenge,
    nc: u32,
}

impl AuthState {
    pub fn new(header: &'static str, challenge: Challenge) -> Self {
        Self {
            header,
            challenge,
            nc: 0,
        }
    }

    /// The `(header, value)` answering the challenge for `method uri`.
    pub fn answer(
        &mut self,
        method: &str,
        uri: &str,
        user: &str,
        pw: &str,
    ) -> (&'static str, String) {
        self.nc += 1;
        (
            self.header,
            self.challenge.answer(method, uri, user, pw, self.nc),
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Phase {
    /// Waiting to (re-)register at the given time.
    Idle(Instant),
    /// DNS lookup or REGISTER transaction in flight.
    Busy,
}

pub struct Trunk {
    call_id: String,
    from_tag: String,
    pub cseq: u32,
    /// The SBC's addresses, preferred first.
    pub addrs: Vec<SocketAddr>,
    pub auth: Option<AuthState>,
    /// The SBC address that accepted the registration, and its expiry.
    pub registered: Option<(SocketAddr, Instant)>,
    phase: Phase,
    backoff: Duration,
    /// Raised by a `423 Interval Too Brief`.
    min_expires: u32,
    /// Our address as the SBC sees it, learned from `received`/`rport` on
    /// its REGISTER replies (RFC 3581) when sippr sits behind a NAT.
    pub nat: Option<SocketAddr>,
}

impl Trunk {
    pub fn new(public_ip: IpAddr) -> Self {
        Self {
            call_id: util::new_call_id(public_ip),
            from_tag: util::random_tag(),
            cseq: 0,
            addrs: Vec::new(),
            auth: None,
            registered: None,
            phase: Phase::Idle(Instant::now()),
            backoff: BACKOFF_MIN,
            min_expires: 0,
            nat: None,
        }
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        let idle = match self.phase {
            Phase::Idle(at) => Some(at),
            Phase::Busy => None,
        };
        idle.into_iter()
            .chain(self.registered.map(|(_, until)| until))
            .min()
    }

    #[cfg(test)]
    pub fn next_attempt(&self) -> Option<Instant> {
        match self.phase {
            Phase::Idle(at) => Some(at),
            Phase::Busy => None,
        }
    }
}

impl Engine {
    /// The trunk is registered: calls may use it.
    pub(super) fn trunk_ready(&self, now: Instant) -> bool {
        self.trunk.registered.is_some_and(|(_, until)| until > now)
    }

    /// SBC addresses for a call: the one holding the registration first.
    pub(super) fn trunk_addrs(&self) -> Vec<SocketAddr> {
        let mut a = self.trunk.addrs.clone();
        if let Some((r, _)) = self.trunk.registered {
            a.retain(|x| *x != r);
            a.insert(0, r);
        }
        a
    }

    pub(super) fn trunk_timers(&mut self, now: Instant) {
        if let Some((addr, until)) = self.trunk.registered {
            if until <= now {
                warn!("trunk registration with {addr} lapsed");
                self.trunk.registered = None;
            }
        }
        if let Phase::Idle(at) = self.trunk.phase {
            if at <= now {
                self.trunk.phase = Phase::Busy;
                let (proxy, ctrl) = (self.config.trunk.proxy.clone(), self.ctrl_tx.clone());
                tokio::spawn(async move {
                    let r = socket::resolve(&proxy).await;
                    let _ = ctrl.send(Control::TrunkResolved(r));
                });
            }
        }
    }

    pub(super) fn on_trunk_resolved(&mut self, res: Result<Vec<SocketAddr>>) {
        match res {
            Err(e) => self.trunk_failed(&format!("{e:#}")),
            Ok(mut addrs) => {
                // Stay on the SBC node we know answers, whatever DNS order.
                let known = self.trunk.registered.map(|(a, _)| a).or(self
                    .trunk
                    .addrs
                    .first()
                    .copied());
                if let Some(i) = known.and_then(|k| addrs.iter().position(|a| *a == k)) {
                    addrs[..=i].rotate_right(1);
                }
                self.trunk.addrs = addrs.clone();
                let expires = self.config.trunk.expires.max(self.trunk.min_expires);
                let req = self.trunk_register_request(expires);
                self.send_request(Side::Public, req, addrs, Purpose::Register);
            }
        }
    }

    fn trunk_register_request(&mut self, expires: u32) -> Request {
        self.trunk.cseq += 1;
        let t = &self.config.trunk;
        let aor = format!("<{}>", t.aor());
        let mut h = Headers::default();
        h.push("Via", self.via(Side::Public));
        h.push("Max-Forwards", "70");
        h.push("From", util::with_tag(&aor, &self.trunk.from_tag));
        h.push("To", aor);
        h.push("Call-ID", self.trunk.call_id.clone());
        h.push("CSeq", format!("{} REGISTER", self.trunk.cseq));
        h.push("Contact", self.contact(Side::Public));
        h.push("Expires", expires.to_string());
        if let Some(ua) = &t.user_agent {
            h.push("User-Agent", ua.clone());
        }
        h.push("Allow", util::ALLOW);
        Request {
            method: Method::Register,
            uri: format!("sip:{}", t.domain),
            version: "SIP/2.0".to_string(),
            headers: h,
            body: Vec::new(),
        }
    }

    /// Behind a NAT the SBC reports the address it sees us at (RFC 3581):
    /// advertise that instead. `true` when the advertised address changed.
    pub(super) fn learn_nat(&mut self, resp: &Response) -> bool {
        let base = self.base_public_addr();
        let seen = nat_seen(resp, base);
        if seen == self.trunk.nat {
            return false;
        }
        match seen {
            Some(a) => match self.config.sip.public_ip {
                Some(cfg_ip) if a.ip() != cfg_ip => warn!(
                    "trunk: SBC sees us as {a}, which differs from configured sip.public_ip {cfg_ip}; switching to {a}"
                ),
                _ => warn!("trunk: behind NAT, the SBC sees us as {a}; advertising it"),
            },
            None => info!("trunk: no NAT reported any more; advertising {base}"),
        }
        self.trunk.nat = seen;
        true
    }

    /// `nat_moved`: this reply changed our advertised address, so a `2xx`
    /// registered the old one: register again at once.
    pub(super) fn on_register_response(
        &mut self,
        resp: &Response,
        src: SocketAddr,
        nat_moved: bool,
    ) {
        let now = Instant::now();
        if nat_moved && (200..300).contains(&resp.status_code) {
            self.trunk.phase = Phase::Idle(now);
            return;
        }
        match resp.status_code {
            200..=299 => {
                let granted = granted_expires(resp).unwrap_or(self.config.trunk.expires);
                if granted == 0 {
                    return self.trunk_failed("registrar granted 0 s");
                }
                let changed = self.trunk.registered.map(|(a, _)| a) != Some(src);
                self.trunk.registered = Some((src, now + Duration::from_secs(granted.into())));
                self.trunk.addrs.retain(|a| *a != src);
                self.trunk.addrs.insert(0, src);
                let refresh = Duration::from_secs(u64::from(granted) * 4 / 5).max(BACKOFF_MIN);
                self.trunk.phase = Phase::Idle(now + refresh);
                self.trunk.backoff = BACKOFF_MIN;
                if changed {
                    info!("trunk registered with {src} ({granted} s)");
                } else {
                    debug!("trunk registration refreshed with {src} ({granted} s)");
                }
            }
            423 => {
                let min = resp
                    .headers
                    .get("min-expires")
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(self.config.trunk.expires * 2);
                warn!("trunk: registrar wants at least {min} s");
                self.trunk.min_expires = min;
                self.trunk.phase = Phase::Idle(now);
            }
            s => self.trunk_failed(&format!("{s} {}", resp.reason)),
        }
    }

    /// The REGISTER failed: retry after the backoff, doubling it.
    pub(super) fn trunk_failed(&mut self, why: &str) {
        let wait = self.trunk.backoff;
        warn!(
            "trunk registration failed: {why}; retrying in {} s",
            wait.as_secs()
        );
        self.trunk.phase = Phase::Idle(Instant::now() + wait);
        self.trunk.backoff = (wait * 2).min(BACKOFF_MAX);
    }

    /// Shutdown: remove the registration (best effort, not retransmitted).
    pub(super) fn trunk_unregister(&mut self) {
        let Some((addr, _)) = self.trunk.registered else {
            return;
        };
        let mut req = self.trunk_register_request(0);
        let t = &self.config.trunk;
        if let Some(a) = &mut self.trunk.auth {
            let (name, value) = a.answer("REGISTER", &req.uri, t.auth_user(), &t.password);
            req.headers.push(name, value);
        }
        info!("trunk: unregistering from {addr}");
        self.send(Side::Public, &req.to_bytes(), addr);
    }
}

/// Our public address as the SBC saw it (RFC 3581): `received` and `rport`
/// on the top Via, each defaulting to what our own Via said (the SBC omits
/// `received` when the source matched it). `None` when that is `local`, our
/// interface address: no NAT.
fn nat_seen(resp: &Response, local: SocketAddr) -> Option<SocketAddr> {
    let via = SipVia::parse(resp.headers.get("via")?).ok()?;
    let top = via.entries().first()?;
    let ip = top
        .received()
        .and_then(|r| r.parse().ok())
        .or(top.host().ip())
        .unwrap_or(local.ip());
    let port = top.rport().flatten().or(top.port()).unwrap_or(local.port());
    let seen = SocketAddr::new(ip, port);
    (seen != local).then_some(seen)
}

/// The lifetime a `2xx` to REGISTER grants: the first Contact `expires`
/// parameter, else the `Expires` header.
fn granted_expires(resp: &Response) -> Option<u32> {
    resp.headers
        .get_all("contact")
        .filter_map(|c| SipContact::parse(c).ok())
        .find_map(|c| {
            c.entries()
                .iter()
                .find_map(|e| e.param("expires").flatten().and_then(|s| s.parse().ok()))
        })
        .or_else(|| {
            resp.headers
                .get("expires")
                .and_then(|s| s.trim().parse().ok())
        })
}
