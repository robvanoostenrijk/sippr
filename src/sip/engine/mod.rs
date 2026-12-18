//! SIP engine: a back-to-back user agent (B2BUA) on a single event loop.
//!
//! sippr registers with the provider's SBC as a SIP trunk ([`trunk`]) and is
//! the registrar for the local devices ([`registrar`]). A call is two
//! independent dialogs bridged by sippr ([`call`]): the trunk leg on the
//! public interface and a device leg on the private one, with the RTP relay
//! between them. The trunk carries one call at a time: a second outgoing
//! attempt, or an incoming call while busy, gets `486 Busy Here`. An incoming
//! call rings every registered device; the first to answer takes it.
//!
//! One task owns all state and waits on both SIP sockets, the active call's
//! RTP/RTCP sockets, the earliest timer and control messages; every event is
//! handled to completion on `&mut self`, so there are no locks. Sends never
//! block: UDP `try_send_to` queues the datagram or drops it, as the network
//! might.
//!
//! Every request sippr sends runs a client transaction ([`ClientTx`]
//! timers, failover across the trunk's SBC addresses), keyed by our Via
//! branch; a final response to an INVITE is ACKed here, for every leg.
//! Every request received opens a server transaction that absorbs its
//! retransmissions by re-sending the last response.

mod call;
mod registrar;
#[cfg(test)]
mod tests;
mod trunk;

use std::{
    collections::{hash_map::RandomState, HashMap},
    future::{poll_fn, Future},
    net::SocketAddr,
    sync::Arc,
    task::Poll,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use log::{debug, info, warn};
use tokio::{
    io::ReadBuf,
    net::UdpSocket,
    sync::{mpsc, oneshot},
};

use super::{
    digest::Challenge,
    message::{top_via_branch, Method, Request, Response, SipMessage},
    transaction::{self, Action, ClientTx},
    util::{self, cseq, cseq_method, pretty_sip},
};
use crate::{
    config::Config,
    net::{cidr, socket},
    rtp::PortPool,
    state::{self, State},
};
use call::{Call, LegRef};
pub use socket::Side;
use trunk::{AuthState, Trunk};

const MAX_DATAGRAM: usize = 8192;
/// Largest RTP/RTCP datagram relayed; bigger ones are truncated by the kernel.
const MAX_MEDIA: usize = 2048;
/// How long a finished transaction lingers to absorb retransmissions.
const LINGER: Duration = transaction::TIMER_BF;
/// Cap on cached server transactions so a public UDP flood cannot exhaust memory.
const MAX_STXS: usize = 4096;
/// How long a received INVITE's server transaction absorbs retransmissions.
const INVITE_STX: Duration =
    Duration::from_secs(transaction::TIMER_C.as_secs() + 2 * transaction::TIMER_BF.as_secs());
/// Headers every request must carry to be processed (RFC 3261 §8.1.1).
const MANDATORY: [&str; 5] = ["via", "from", "to", "call-id", "cseq"];
/// Debounce interval for registration-state writes.
const SAVE_INTERVAL: Duration = Duration::from_secs(1);

/// A bound interface socket plus its resolved address.
#[derive(Clone)]
pub struct Endpoint {
    pub side: Side,
    pub socket: Arc<UdpSocket>,
    pub addr: SocketAddr,
}

/// What a client transaction's responses are for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// The trunk's REGISTER.
    Register,
    /// A leg's INVITE.
    Invite(LegRef),
    /// An in-dialog request (BYE) on a leg.
    InDialog(LegRef),
    /// A CANCEL, or a BYE for a dialog no longer part of any call.
    Fire,
}

/// CANCEL handling of an INVITE client transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cancel {
    No,
    /// Send it once a provisional arrives (RFC 3261 §9.1).
    Wanted,
    Sent,
}

/// A request sippr sent and retransmits until it is answered.
struct Ctx {
    timers: ClientTx,
    side: Side,
    dest: SocketAddr,
    /// Further addresses tried in turn while `dest` stays silent.
    alternates: Vec<SocketAddr>,
    req: Request,
    bytes: Vec<u8>,
    purpose: Purpose,
    auth_retried: bool,
    provisional: bool,
    cancel: Cancel,
    /// Once a final response arrived: the ACK sent for it (INVITE), re-sent
    /// for a retransmitted final, and when the entry goes.
    done: Option<(Option<Vec<u8>>, Instant)>,
}

/// A received request's server transaction.
struct Stx {
    /// The last response sent, re-sent for a retransmission.
    last: Option<Vec<u8>>,
    expires: Instant,
}

/// Messages into the loop: control from `main`, and results of work the loop
/// handed off.
pub enum Control {
    /// SIGHUP: new config and endpoints (possibly the same sockets).
    Reload {
        config: Box<Config>,
        public: Endpoint,
        private: Endpoint,
    },
    /// Unregister the trunk, flush the device state and stop.
    Shutdown(oneshot::Sender<Result<()>>),
    /// The trunk proxy's DNS lookup finished.
    TrunkResolved(Result<Vec<SocketAddr>>),
    /// A background state-file write failed: write again on the next tick.
    SaveFailed,
    /// Tests: run a closure against the engine's state inside the loop.
    #[cfg(test)]
    Inspect(Box<dyn FnOnce(&mut Engine) + Send>),
}

/// One event the loop woke for.
enum Event {
    Sip(Side, usize, SocketAddr),
    Media(bool, Side, usize, SocketAddr),
    Timer,
    Control(Option<Control>),
}

pub struct Engine {
    config: Config,
    public: Endpoint,
    private: Endpoint,
    /// Device registrations.
    state: State,
    next_save: Instant,
    trunk: Trunk,
    ctxs: HashMap<String, Ctx>,
    stxs: HashMap<String, Stx>,
    /// The call on the trunk, if any.
    call: Option<Call>,
    next_call: u64,
    pool: PortPool,
    /// Key for the registrar's stateless nonces.
    nonce_key: RandomState,
    /// `--sip-log`: pretty-print every received/sent SIP packet to the log.
    sip_log: bool,
    ctrl_tx: mpsc::UnboundedSender<Control>,
    ctrl_rx: mpsc::UnboundedReceiver<Control>,
    sip_buf: Vec<u8>,
    media_buf: Vec<u8>,
    /// Rotating start for fair socket polling.
    turn: usize,
}

fn tx_key(branch: &str, method: &str) -> String {
    format!("{branch}:{}", method.to_ascii_uppercase())
}

fn stx_key(req: &Request, src: SocketAddr) -> Option<String> {
    Some(format!(
        "{}|{}|{src}",
        top_via_branch(&req.headers)?,
        req.method
    ))
}

impl Engine {
    pub fn new(
        config: Config,
        mut state: State,
        public: Endpoint,
        private: Endpoint,
        sip_log: bool,
    ) -> Self {
        let known: Vec<String> = config.devices.iter().map(|d| d.username.clone()).collect();
        state.retain(|r| known.contains(&r.device));
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        Self {
            pool: PortPool::new(config.rtp.port_range),
            trunk: Trunk::new(public.addr.ip()),
            config,
            public,
            private,
            state,
            next_save: Instant::now() + SAVE_INTERVAL,
            ctxs: HashMap::new(),
            stxs: HashMap::new(),
            call: None,
            next_call: 1,
            nonce_key: RandomState::new(),
            sip_log,
            ctrl_tx,
            ctrl_rx,
            sip_buf: vec![0; MAX_DATAGRAM],
            media_buf: vec![0; MAX_MEDIA],
            turn: 0,
        }
    }

    /// A handle for sending [`Control`] messages into the loop.
    pub fn control(&self) -> mpsc::UnboundedSender<Control> {
        self.ctrl_tx.clone()
    }

    /// Run until a [`Control::Shutdown`] arrives.
    pub async fn run(mut self) {
        info!("SIP engine running");
        loop {
            let ev = self.next_event().await;
            let now = Instant::now();
            match ev {
                Event::Sip(side, n, src) => {
                    let buf = std::mem::take(&mut self.sip_buf);
                    if let Err(e) = self.handle(side, &buf[..n], src) {
                        warn!("{}: {src}: {e:#}", side.label());
                    }
                    self.sip_buf = buf;
                }
                Event::Media(rtcp, side, n, src) => {
                    let cidrs = &self.config.interfaces;
                    let side = match &self.call {
                        Some(c) if self.shared() => {
                            c.relay.side_of(rtcp, src, &cidrs.private_allowed_cidrs)
                        }
                        _ => side,
                    };
                    let allowed = match side {
                        Side::Public => &cidrs.public_allowed_cidrs,
                        Side::Private => &cidrs.private_allowed_cidrs,
                    };
                    if let Some(c) = &mut self.call {
                        c.relay
                            .relay(rtcp, side, &self.media_buf[..n], src, allowed, now);
                    }
                }
                Event::Timer => self.on_timers(now),
                Event::Control(Some(Control::Shutdown(done))) => {
                    self.hang_up_all("shutdown");
                    self.trunk_unregister();
                    let _ = done.send(self.state.save().context("flushing registration state"));
                    return;
                }
                Event::Control(Some(c)) => self.on_control(c),
                Event::Control(None) => return,
            }
        }
    }

    /// Wait for the next event. Control messages come first; the sockets are
    /// then polled round-robin from a rotating start, so a flood on one
    /// cannot starve the others; the timer is the earliest of all deadlines.
    async fn next_event(&mut self) -> Event {
        let wake = self.next_deadline();
        let sleep = tokio::time::sleep_until(wake.into());
        tokio::pin!(sleep);
        self.turn = self.turn.wrapping_add(1);
        let shared = self.shared();
        let Self {
            public,
            private,
            call,
            ctrl_rx,
            sip_buf,
            media_buf,
            turn,
            ..
        } = self;
        // Sources: the two SIP sockets, then the call's four media sockets.
        let total = 2 + if call.is_some() { 4 } else { 0 };
        poll_fn(|cx| {
            if let Poll::Ready(c) = ctrl_rx.poll_recv(cx) {
                return Poll::Ready(Event::Control(c));
            }
            if sleep.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Event::Timer);
            }
            for k in 0..total {
                let j = (*turn + k) % total;
                if j == 1 && shared {
                    continue; // one socket, polled as the public one
                }
                if j < 2 {
                    let ep = if j == 0 { &*public } else { &*private };
                    let mut buf = ReadBuf::new(sip_buf);
                    match ep.socket.poll_recv_from(cx, &mut buf) {
                        Poll::Ready(Ok(src)) => {
                            return Poll::Ready(Event::Sip(ep.side, buf.filled().len(), src))
                        }
                        // Transient (e.g. an ICMP error surfacing as ECONNREFUSED).
                        Poll::Ready(Err(e)) => warn!("{}: recv failed: {e}", ep.side.label()),
                        Poll::Pending => {}
                    }
                } else if let Some(c) = call.as_ref() {
                    let Some((rtcp, side, sock)) = c.relay.sockets().nth(j - 2) else {
                        continue;
                    };
                    let mut buf = ReadBuf::new(media_buf);
                    match sock.poll_recv_from(cx, &mut buf) {
                        Poll::Ready(Ok(src)) => {
                            let n = buf.filled().len();
                            return Poll::Ready(Event::Media(rtcp, side, n, src));
                        }
                        Poll::Ready(Err(e)) => debug!("{} media recv: {e}", side.label()),
                        Poll::Pending => {}
                    }
                }
            }
            Poll::Pending
        })
        .await
    }

    fn next_deadline(&self) -> Instant {
        let ctxs = self.ctxs.values().map(|c| match &c.done {
            Some((_, at)) => *at,
            None => c.timers.next_wake(),
        });
        let stxs = self.stxs.values().map(|s| s.expires);
        ctxs.chain(stxs)
            .chain(self.call.as_ref().map(Call::next_deadline))
            .chain(self.trunk.next_deadline())
            .fold(self.next_save, Instant::min)
    }

    /// Fire every timer that is due at `now`.
    fn on_timers(&mut self, now: Instant) {
        // Client transactions: retransmit / fail over / CANCEL / time out.
        let mut cancels = Vec::new();
        let mut timeouts = Vec::new();
        let (public, private, sip_log) = (&self.public, &self.private, self.sip_log);
        self.ctxs.retain(|key, c| {
            if let Some((_, until)) = c.done {
                return until > now;
            }
            let ep = side_ep(public, private, c.side);
            match c.timers.on_timer(now) {
                None => {}
                Some(Action::Retransmit) => ep.socket_send(&c.bytes, c.dest, sip_log),
                Some(Action::Failover) => {
                    let next = c.alternates.remove(0);
                    warn!(
                        "{} to {}: no response, failing over to {next}",
                        c.req.method, c.dest
                    );
                    c.dest = next;
                    c.timers.retarget(now);
                    if !c.alternates.is_empty() {
                        c.timers.arm_failover(now);
                    }
                    ep.socket_send(&c.bytes, c.dest, sip_log);
                }
                Some(Action::Cancel) => {
                    debug!("tx {key}: Timer C expired, sending CANCEL");
                    if c.cancel == Cancel::No {
                        c.cancel = Cancel::Sent;
                        cancels.push((c.side, c.dest, util::build_cancel(&c.req)));
                    }
                }
                Some(Action::TimedOut) => {
                    timeouts.push(key.clone());
                }
            }
            true
        });
        for (side, dest, cancel) in cancels {
            self.send_request(side, cancel, vec![dest], Purpose::Fire);
        }
        for key in timeouts {
            self.ctx_timed_out(&key, now);
        }
        self.stxs.retain(|_, s| s.expires > now);
        self.call_timers(now);
        self.trunk_timers(now);
        if self.next_save <= now {
            self.next_save = now + SAVE_INTERVAL;
            self.save_state();
        }
    }

    /// A client transaction got no final response at all.
    fn ctx_timed_out(&mut self, key: &str, now: Instant) {
        let Some(c) = self.ctxs.get_mut(key) else {
            return;
        };
        c.done = Some((None, now + LINGER));
        let (purpose, dest) = (c.purpose, c.dest);
        let req = c.req.clone();
        let peer = match c.side {
            Side::Public => "upstream",
            Side::Private => "device",
        };
        warn!("{} to {peer} {dest}: no response", req.method);
        match purpose {
            Purpose::Register => self.trunk_failed("no response from any SBC address"),
            Purpose::Invite(leg) => {
                let resp = util::response(&req, 408, None);
                self.on_invite_response(leg, &req, &resp, dest);
            }
            Purpose::InDialog(_) | Purpose::Fire => {}
        }
    }

    /// Serialise dirty state here; write and fsync it on a blocking thread.
    fn save_state(&mut self) {
        let text = match self.state.snapshot_if_dirty() {
            Ok(Some(t)) => t,
            Ok(None) => return,
            Err(e) => return warn!("state serialisation failed: {e:#}"),
        };
        let (path, ctrl) = (self.state.path().to_path_buf(), self.ctrl_tx.clone());
        tokio::task::spawn_blocking(move || {
            if let Err(e) = state::write_atomic(&path, &text) {
                warn!("state save failed: {e:#}");
                let _ = ctrl.send(Control::SaveFailed);
            }
        });
    }

    fn on_control(&mut self, c: Control) {
        match c {
            Control::Reload {
                config,
                public,
                private,
            } => {
                info!("reloaded config");
                let moved = public.addr != self.public.addr || private.addr != self.private.addr;
                if moved && self.call.is_some() {
                    // The relay and both dialogs still point at the old
                    // address: the call cannot survive the move.
                    self.end_call("interface address changed");
                }
                let trunk_changed = {
                    let (a, b) = (&self.config.trunk, &config.trunk);
                    (
                        &a.proxy,
                        &a.domain,
                        &a.username,
                        a.auth_user(),
                        &a.password,
                        a.expires,
                    ) != (
                        &b.proxy,
                        &b.domain,
                        &b.username,
                        b.auth_user(),
                        &b.password,
                        b.expires,
                    )
                } || public.addr != self.public.addr
                    || config.sip.public_ip != self.config.sip.public_ip;
                self.pool.resize(config.rtp.port_range);
                self.config = *config;
                self.public = public;
                self.private = private;
                let known: Vec<String> = self
                    .config
                    .devices
                    .iter()
                    .map(|d| d.username.clone())
                    .collect();
                self.state.retain(|r| known.contains(&r.device));
                if trunk_changed {
                    info!("trunk settings changed: registering afresh");
                    self.trunk = Trunk::new(self.public.addr.ip());
                }
            }
            Control::TrunkResolved(res) => self.on_trunk_resolved(res),
            Control::SaveFailed => self.state.mark_dirty(),
            #[cfg(test)]
            Control::Inspect(f) => f(self),
            Control::Shutdown(_) => unreachable!("handled in run()"),
        }
    }

    /// Both sides on one interface: one SIP socket, one relay socket per
    /// port, and each packet's side decided by its source.
    fn shared(&self) -> bool {
        self.public.addr == self.private.addr
    }

    /// The side a SIP packet from `src` belongs to. On a single interface:
    /// the SBC's addresses are public, `private_allowed_cidrs` (required
    /// there) are the devices, anything else is public.
    fn side_of(&self, received: Side, src: SocketAddr) -> Side {
        if !self.shared() {
            return received;
        }
        let sbc = self.trunk.addrs.iter().any(|a| a.ip() == src.ip());
        let private = &self.config.interfaces.private_allowed_cidrs;
        if !sbc && cidr::allowed(private, src.ip()) {
            Side::Private
        } else {
            Side::Public
        }
    }

    fn ep(&self, side: Side) -> &Endpoint {
        side_ep(&self.public, &self.private, side)
    }

    fn allowed(&self, side: Side) -> &[cidr::Cidr] {
        match side {
            Side::Public => &self.config.interfaces.public_allowed_cidrs,
            Side::Private => &self.config.interfaces.private_allowed_cidrs,
        }
    }

    fn send(&self, side: Side, bytes: &[u8], to: SocketAddr) {
        self.ep(side).socket_send(bytes, to, self.sip_log);
    }

    /// Configured `sip.public_ip` (with the public socket's port), else the
    /// public interface address.
    pub(super) fn base_public_addr(&self) -> SocketAddr {
        self.config
            .sip
            .public_ip
            .map_or(self.public.addr, |ip| SocketAddr::new(ip, self.public.addr.port()))
    }

    /// Our address as `side`'s peers must reach it: on the public side,
    /// the NAT address the SBC reported if any, else `sip.public_ip` or the
    /// interface address.
    fn advertised(&self, side: Side) -> SocketAddr {
        match side {
            Side::Public => self.trunk.nat.unwrap_or_else(|| self.base_public_addr()),
            Side::Private => self.private.addr,
        }
    }

    /// A Via header for a request sippr originates on `side`.
    fn via(&self, side: Side) -> String {
        format!(
            "SIP/2.0/UDP {};branch={};rport",
            self.advertised(side),
            util::new_branch()
        )
    }

    // ── receiving ────────────────────────────────────────────────────────

    fn handle(&mut self, side: Side, bytes: &[u8], src: SocketAddr) -> Result<()> {
        let side = self.side_of(side, src);
        let allowed = cidr::allowed(self.allowed(side), src.ip());
        // RFC 5626 §4.4.1 keepalive: a bare CRLFCRLF "ping" gets a CRLF
        // "pong"; other non-SIP datagrams (e.g. an SBC's "hello") are NAT
        // keepalives too, dropped silently.
        if is_keepalive(bytes) {
            if allowed && bytes == b"\r\n\r\n" {
                let _ = self.ep(side).socket.try_send_to(b"\r\n", src);
            }
            return Ok(());
        }
        log_sip(self.sip_log, side, "Received from", src, bytes);
        let msg = SipMessage::parse(bytes).with_context(|| format!("malformed SIP from {src}"))?;
        let req = match msg {
            SipMessage::Response(resp) => {
                if allowed {
                    self.on_response(side, resp, src);
                } else {
                    debug!("{}: response from {src} dropped (CIDR)", side.label());
                }
                return Ok(());
            }
            SipMessage::Request(req) => req,
        };
        if !allowed {
            debug!("{}: 403 for {src} (CIDR)", side.label());
            self.reply(side, &req, 403, src);
            return Ok(());
        }
        if let Some(h) = MANDATORY.iter().find(|h| req.headers.get(h).is_none()) {
            if req.headers.get("via").is_some() {
                warn!(
                    "{}: 400 for {} from {src}: missing {h}",
                    side.label(),
                    req.method
                );
                self.reply(side, &req, 400, src);
            }
            return Ok(());
        }
        self.on_request(side, req, src);
        Ok(())
    }

    fn on_request(&mut self, side: Side, req: Request, src: SocketAddr) {
        if req.method != Method::Ack {
            if let Some(key) = stx_key(&req, src) {
                if let Some(s) = self.stxs.get(&key) {
                    if let Some(last) = s.last.clone() {
                        self.send(side, &last, src);
                    }
                    return;
                }
                let now = Instant::now();
                if self.stxs.len() >= MAX_STXS {
                    self.stxs.retain(|_, s| s.expires > now);
                }
                if self.stxs.len() < MAX_STXS {
                    let life = if req.method == Method::Invite {
                        INVITE_STX
                    } else {
                        LINGER
                    };
                    self.stxs.insert(
                        key,
                        Stx {
                            last: None,
                            expires: now + life,
                        },
                    );
                }
            }
        }
        let dialog = util::in_dialog(&req);
        match req.method {
            Method::Ack => self.on_ack(side, &req),
            Method::Register if side == Side::Private => self.on_device_register(req, src),
            // Devices register on the private side only.
            Method::Register => self.reply(side, &req, 403, src),
            Method::Invite if !dialog => match side {
                Side::Private => self.outgoing_call(req, src),
                Side::Public => self.incoming_call(req, src),
            },
            Method::Cancel => self.on_cancel(side, req, src),
            _ if dialog => self.on_in_dialog(side, req, src),
            Method::Options => self.reply(side, &req, 200, src),
            Method::Other(ref m) if m == "NOTIFY" => self.reply(side, &req, 200, src),
            _ => self.reply(side, &req, 405, src),
        }
    }

    fn on_response(&mut self, side: Side, resp: Response, src: SocketAddr) {
        let Some(branch) = top_via_branch(&resp.headers) else {
            return;
        };
        let key = tx_key(&branch, &cseq_method(&resp.headers));
        let status = resp.status_code;
        let now = Instant::now();
        let Some(c) = self.ctxs.get(&key) else {
            debug!("{}: response for unknown tx {key}", side.label());
            return;
        };
        if c.side != side {
            return;
        }
        if let Some((ack, _)) = &c.done {
            // A retransmitted final: our ACK got lost.
            if let (true, Some(ack)) = (status >= 200, ack.clone()) {
                self.send(side, &ack, src);
            }
            return;
        }
        let purpose = c.purpose;
        let alive = match purpose {
            Purpose::Invite(leg) => self.call_mut(leg.call()).is_some(),
            _ => true,
        };
        let Some(c) = self.ctxs.get_mut(&key) else {
            return;
        };
        let req = c.req.clone();
        if status < 200 {
            c.timers.on_provisional(now);
            c.provisional = true;
            // A CANCEL waits for a provisional; one for a call already over
            // goes out at once.
            let cancel = c.cancel == Cancel::Wanted || (!alive && c.cancel == Cancel::No);
            if cancel {
                c.cancel = Cancel::Sent;
                self.send_request(side, util::build_cancel(&req), vec![src], Purpose::Fire);
            }
            if let (Purpose::Invite(leg), true) = (purpose, alive) {
                self.on_invite_response(leg, &req, &resp, src);
            }
            return;
        }
        let ack = (req.method == Method::Invite).then(|| util::build_ack(&req, &resp).to_bytes());
        c.done = Some((ack.clone(), now + LINGER));
        let retried = c.auth_retried;
        if let Some(ack) = &ack {
            self.send(side, ack, src);
        }
        // Learn our NAT address from any REGISTER reply, so an authenticated
        // retry already advertises it.
        let nat_moved = purpose == Purpose::Register && self.learn_nat(&resp);
        if matches!(status, 401 | 407)
            && side == Side::Public
            && !retried
            && self.retry_with_auth(&key, &resp, src)
        {
            return;
        }
        match purpose {
            Purpose::Register => self.on_register_response(&resp, src, nat_moved),
            Purpose::Invite(leg) => {
                if alive {
                    self.on_invite_response(leg, &req, &resp, src);
                } else if (200..300).contains(&status) {
                    self.orphan_bye(side, &req, &resp, src);
                }
            }
            Purpose::InDialog(_) | Purpose::Fire => {
                if status >= 300 {
                    debug!("{} answered {status} {}", req.method, resp.reason);
                }
            }
        }
    }

    // ── sending ──────────────────────────────────────────────────────────

    /// Send `req` to the first of `addrs` and run its client transaction;
    /// the other addresses are failed over to while the current one stays
    /// silent. An ACK is just sent.
    fn send_request(
        &mut self,
        side: Side,
        req: Request,
        mut addrs: Vec<SocketAddr>,
        purpose: Purpose,
    ) -> Option<String> {
        let branch = top_via_branch(&req.headers)?;
        if addrs.is_empty() {
            return None;
        }
        let dest = addrs.remove(0);
        let bytes = req.to_bytes();
        self.send(side, &bytes, dest);
        if req.method == Method::Ack {
            return None;
        }
        let now = Instant::now();
        let mut timers = ClientTx::new(req.method == Method::Invite, now);
        if !addrs.is_empty() {
            timers.arm_failover(now);
        }
        let key = tx_key(&branch, req.method.as_str());
        self.ctxs.insert(
            key.clone(),
            Ctx {
                timers,
                side,
                dest,
                alternates: addrs,
                req,
                bytes,
                purpose,
                auth_retried: false,
                provisional: false,
                cancel: Cancel::No,
                done: None,
            },
        );
        Some(key)
    }

    /// Cancel the INVITE `inv` sent earlier: at once if a provisional came
    /// back, else as soon as one does (RFC 3261 §9.1).
    fn cancel_invite(&mut self, inv: &Request) {
        let Some(branch) = top_via_branch(&inv.headers) else {
            return;
        };
        let Some(c) = self.ctxs.get_mut(&tx_key(&branch, "INVITE")) else {
            return;
        };
        if c.done.is_some() || c.cancel != Cancel::No {
            return;
        }
        if c.provisional {
            c.cancel = Cancel::Sent;
            let (side, dest) = (c.side, c.dest);
            self.send_request(side, util::build_cancel(inv), vec![dest], Purpose::Fire);
        } else {
            c.cancel = Cancel::Wanted;
        }
    }

    /// Re-send a challenged trunk request with credentials (new branch,
    /// CSeq + 1). `false` when the challenge cannot be answered.
    fn retry_with_auth(&mut self, key: &str, resp: &Response, src: SocketAddr) -> bool {
        let (in_h, out_h) = if resp.status_code == 407 {
            ("proxy-authenticate", "Proxy-Authorization")
        } else {
            ("www-authenticate", "Authorization")
        };
        let Some(ch) = resp.headers.get(in_h).and_then(Challenge::parse) else {
            return false;
        };
        let Some(c) = self.ctxs.get(key) else {
            return false;
        };
        let (mut req, purpose) = (c.req.clone(), c.purpose);
        let n = cseq(&req.headers).map_or(1, |(n, _)| n) + 1;
        if let Some(v) = req.headers.get_mut("cseq") {
            *v = format!("{n} {}", req.method);
        }
        req.headers.remove_all("via");
        req.headers.insert_top("Via", self.via(Side::Public));
        // The challenge may have revealed our NAT address: the REGISTER's
        // Contact must name it.
        if purpose == Purpose::Register {
            if let Some(v) = req.headers.get_mut("contact") {
                *v = self.contact(Side::Public);
            }
        }
        req.headers.remove_all("authorization");
        req.headers.remove_all("proxy-authorization");
        let mut auth = AuthState::new(out_h, ch);
        let t = &self.config.trunk;
        let (name, value) = auth.answer(req.method.as_str(), &req.uri, t.auth_user(), &t.password);
        req.headers.push(name, value);
        let addrs = match purpose {
            Purpose::Register => {
                self.trunk.cseq = n;
                self.trunk.auth = Some(auth);
                let mut addrs = vec![src];
                addrs.extend(self.trunk.addrs.iter().filter(|a| **a != src));
                addrs
            }
            Purpose::Invite(leg @ LegRef::Trunk(id))
            | Purpose::InDialog(leg @ LegRef::Trunk(id)) => {
                let Some(call) = self.call_mut(id) else {
                    return false;
                };
                call.trunk.dialog.cseq = n;
                if matches!(purpose, Purpose::Invite(_)) {
                    call.trunk.invite = req.clone();
                }
                call.trunk_auth = Some(auth);
                debug!(
                    "call {}: answering the SBC's {} challenge",
                    leg.call(),
                    resp.status_code
                );
                vec![src]
            }
            _ => return false,
        };
        if let Some(k) = self.send_request(Side::Public, req, addrs, purpose) {
            if let Some(c) = self.ctxs.get_mut(&k) {
                c.auth_retried = true;
            }
        }
        true
    }

    /// Answer `req` (received on `side`) with `resp`, remembering it for the
    /// request's retransmissions.
    fn send_response(&mut self, side: Side, req: &Request, resp: Response, to: SocketAddr) {
        let bytes = resp.to_bytes();
        self.send(side, &bytes, to);
        if let Some(s) = stx_key(req, to).and_then(|k| self.stxs.get_mut(&k)) {
            s.last = Some(bytes);
        }
    }

    /// Answer `req` locally with a bare status response.
    fn reply(&mut self, side: Side, req: &Request, status: u16, to: SocketAddr) {
        let tag = (status > 100).then(util::random_tag);
        let mut resp = util::response(req, status, tag.as_deref());
        if status == 405 || (status == 200 && req.method == Method::Options) {
            resp.headers.push("Allow", util::ALLOW);
        }
        self.send_response(side, req, resp, to);
    }
}

/// A NAT keepalive, not SIP: every SIP request and response carries
/// `SIP/2.0` (in its start line and Via), so a datagram without it is one.
fn is_keepalive(bytes: &[u8]) -> bool {
    !bytes.windows(7).any(|w| w == b"SIP/2.0")
}

/// `side`'s endpoint, borrowing only the endpoints (not the whole engine).
fn side_ep<'a>(public: &'a Endpoint, private: &'a Endpoint, side: Side) -> &'a Endpoint {
    match side {
        Side::Public => public,
        Side::Private => private,
    }
}

impl Endpoint {
    /// Send without blocking the loop; a full socket buffer drops the
    /// datagram (logged), which UDP signalling recovers from by retransmission.
    fn socket_send(&self, bytes: &[u8], to: SocketAddr, sip_log: bool) {
        log_sip(sip_log, self.side, "Sent to", to, bytes);
        if let Err(e) = self.socket.try_send_to(bytes, to) {
            warn!("{}: send to {to} failed: {e}", self.side.label());
        }
    }
}

/// `--sip-log`: record one SIP packet under an "[interface] Received
/// from"/"Sent to" header line carrying the datagram size, with the
/// message itself pretty-printed multi-line and tab-indented beneath it.
fn log_sip(enabled: bool, side: Side, header: &str, addr: SocketAddr, bytes: &[u8]) {
    if enabled {
        info!(
            "[{}] {header} {addr} ({} bytes)\n{}",
            side.label(),
            bytes.len(),
            pretty_sip(bytes)
        );
    }
}
