//! Calls: one trunk leg (public) bridged to one device leg (private), each a
//! dialog of its own, with the RTP relay between them.
//!
//! - **Outgoing**: a registered device's INVITE becomes a new INVITE from the
//!   trunk identity to the SBC. Ringing, early media, the answer and failures
//!   are relayed back; a second device calling meanwhile gets `486`.
//! - **Incoming**: the SBC's INVITE rings every registered device at once.
//!   The first `2xx` wins and is bridged; the other devices are cancelled (or,
//!   answering too late, hung up). With every device failing the caller gets
//!   `486` if one was busy, else `480`.
//!
//! In-call requests (session refresh re-INVITE, UPDATE, INFO, OPTIONS) are
//! answered by sippr on each leg; a device's hold re-INVITE re-points the
//! relay but is not signalled to the SBC.

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use log::{debug, info, warn};

use super::*;
use crate::{
    rtp::relay,
    sip::{
        message::{Headers, Uri, UriParse},
        sdp,
        transaction::{T1, T2},
        util::{self, tag_of, with_tag, without_tag},
    },
};

/// A leg of a call: the trunk leg, or the `n`th device leg.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegRef {
    Trunk(u64),
    Device(u64, usize),
}

impl LegRef {
    pub fn call(self) -> u64 {
        match self {
            LegRef::Trunk(id) | LegRef::Device(id, _) => id,
        }
    }
}

/// One side's dialog, from sippr's point of view.
#[derive(Debug, Clone)]
pub struct Dialog {
    pub side: Side,
    /// Where in-dialog requests are sent.
    pub peer: SocketAddr,
    pub call_id: String,
    /// Our name-addr (no tag) and tag.
    pub local: String,
    pub local_tag: String,
    pub remote: String,
    pub remote_tag: Option<String>,
    /// The remote target (its Contact URI): our Request-URI.
    pub target: String,
    pub routes: Vec<String>,
    /// Our CSeq counter.
    pub cseq: u32,
}

impl Dialog {
    /// The UAS side of a dialog created by the INVITE `inv` from `src`.
    fn uas(side: Side, inv: &Request, src: SocketAddr) -> Self {
        let h = &inv.headers;
        Self {
            side,
            peer: src,
            call_id: h.get("call-id").unwrap_or_default().to_string(),
            local: without_tag(h.get("to").unwrap_or_default()),
            local_tag: util::random_tag(),
            remote: without_tag(h.get("from").unwrap_or_default()),
            remote_tag: h.get("from").and_then(tag_of),
            target: util::contact_uri(h).unwrap_or_else(|| inv.uri.clone()),
            routes: h.get_all("record-route").map(str::to_string).collect(),
            cseq: 0,
        }
    }

    /// A response from the remote UAS establishes / updates the dialog.
    fn confirm(&mut self, resp: &Response, src: SocketAddr) {
        if let Some(t) = resp.headers.get("to").and_then(tag_of) {
            self.remote_tag = Some(t);
        }
        if let Some(c) = util::contact_uri(&resp.headers) {
            self.target = c;
        }
        let rr = util::reversed_record_routes(&resp.headers);
        if !rr.is_empty() {
            self.routes = rr;
        }
        self.peer = src;
    }

    /// A new request within (or creating) the dialog.
    fn request(&mut self, method: Method, via: String, contact: String) -> Request {
        self.cseq += 1;
        let mut h = Headers::default();
        h.push("Via", via);
        h.push("Max-Forwards", "70");
        h.push("From", with_tag(&self.local, &self.local_tag));
        h.push(
            "To",
            match &self.remote_tag {
                Some(t) => with_tag(&self.remote, t),
                None => self.remote.clone(),
            },
        );
        h.push("Call-ID", self.call_id.clone());
        h.push("CSeq", format!("{} {method}", self.cseq));
        for r in &self.routes {
            h.push("Route", r.clone());
        }
        if matches!(method, Method::Invite) {
            h.push("Contact", contact);
        }
        Request {
            method,
            uri: self.target.clone(),
            version: "SIP/2.0".to_string(),
            headers: h,
            body: Vec::new(),
        }
    }

    /// Whether `req` (received on `side`) belongs to this dialog.
    fn matches(&self, side: Side, req: &Request) -> bool {
        self.side == side
            && req.headers.get("call-id") == Some(self.call_id.as_str())
            && req.headers.get("to").and_then(tag_of).as_deref() == Some(self.local_tag.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Outgoing,
    Incoming,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegState {
    Trying,
    Ringing,
    Failed(u16),
    Answered,
}

pub struct TrunkLeg {
    pub dialog: Dialog,
    /// Outgoing: the INVITE we sent. Incoming: the INVITE received.
    pub invite: Request,
    /// The SDP we last offered or answered on this leg.
    pub local_sdp: Vec<u8>,
}

pub struct DeviceLeg {
    pub device: String,
    pub dialog: Dialog,
    /// Outgoing: the INVITE received. Incoming: the INVITE we sent.
    pub invite: Request,
    pub state: LegState,
    pub local_sdp: Vec<u8>,
}

/// A `2xx` to an INVITE we answered, retransmitted until the ACK (RFC 3261
/// §13.3.1.4).
struct OkRetx {
    side: Side,
    to: SocketAddr,
    bytes: Vec<u8>,
    next: Instant,
    interval: Duration,
    until: Instant,
}

pub struct Call {
    pub id: u64,
    pub direction: Direction,
    pub trunk: TrunkLeg,
    pub devices: Vec<DeviceLeg>,
    pub relay: relay::Relay,
    pub port: u16,
    pub answered: bool,
    /// The SBC's digest challenge for this call, answered on in-dialog
    /// requests too.
    pub trunk_auth: Option<AuthState>,
    ok_retx: Option<OkRetx>,
    /// Ringing already signalled to the SBC (incoming).
    ringing_sent: bool,
}

impl Call {
    pub fn next_deadline(&self) -> Instant {
        let idle = self.relay.idle_deadline();
        self.ok_retx
            .as_ref()
            .map_or(idle, |r| idle.min(r.next).min(r.until))
    }

    fn leg(&self, leg: LegRef) -> Option<&Dialog> {
        match leg {
            LegRef::Trunk(_) => Some(&self.trunk.dialog),
            LegRef::Device(_, i) => self.devices.get(i).map(|d| &d.dialog),
        }
    }

    /// The device leg bridged to the trunk.
    fn bridged(&self) -> Option<usize> {
        match self.direction {
            Direction::Outgoing => Some(0),
            Direction::Incoming => self
                .devices
                .iter()
                .position(|d| d.state == LegState::Answered),
        }
    }
}

/// A Request-URI user part fit for `user=phone`.
fn is_phone_number(user: &str) -> bool {
    !user.is_empty()
        && user
            .chars()
            .all(|c| c.is_ascii_digit() || "+*#".contains(c))
}

impl Engine {
    pub(super) fn call_mut(&mut self, id: u64) -> Option<&mut Call> {
        self.call.as_mut().filter(|c| c.id == id)
    }

    /// Open the RTP relay for a new call; `None` when no port pair is free.
    fn open_relay(&mut self) -> Option<(relay::Relay, u16)> {
        let port = self.pool.alloc()?;
        match relay::Relay::open(
            port,
            self.public.addr.ip(),
            self.private.addr.ip(),
            self.config.rtp.dscp,
        ) {
            Ok(r) => Some((r, port)),
            Err(e) => {
                warn!("RTP relay bind on port {port} failed: {e:#}");
                self.pool.release(port);
                None
            }
        }
    }

    /// Point `side`'s relay legs at the media described by an SDP body
    /// received from `src`. The far side's `c=` is taken as-is; a device's
    /// ports are paired with its signalling address (its `c=` may be behind
    /// a NAT).
    fn seed_media(&mut self, side: Side, body: &[u8], src: SocketAddr) {
        let Some(m) = sdp::sdp_media(body) else {
            return;
        };
        let (rtp, rtcp) = match side {
            Side::Public => {
                let Some(ip) = m.conn else { return };
                (
                    SocketAddr::new(ip, m.rtp),
                    SocketAddr::new(m.rtcp_ip.unwrap_or(ip), m.rtcp),
                )
            }
            Side::Private => (
                SocketAddr::new(src.ip(), m.rtp),
                SocketAddr::new(src.ip(), m.rtcp),
            ),
        };
        let allowed = self.allowed(side).to_vec();
        if let Some(c) = &mut self.call {
            c.relay.rtp.leg_mut(side).seed(rtp, &allowed);
            c.relay.rtcp.leg_mut(side).seed(rtcp, &allowed);
        }
    }

    /// `body` re-pointed at the relay on `side`'s interface.
    fn relay_sdp(&self, side: Side, body: &[u8]) -> Vec<u8> {
        let mut out = body.to_vec();
        let port = self.call.as_ref().map(|c| c.port);
        sdp::rewrite_sdp(&mut out, self.advertised(side).ip(), port);
        out
    }

    /// End the call: the relay's sockets close and its ports are free.
    pub(super) fn end_call(&mut self, why: &str) {
        if let Some(c) = self.call.take() {
            info!("call {} ended: {why}", c.id);
            self.pool.release(c.port);
        }
    }

    /// A response to the INVITE received on `leg`'s dialog.
    fn answer_invite(
        &mut self,
        leg: LegRef,
        status: u16,
        reason: Option<&str>,
        sdp: Option<Vec<u8>>,
    ) {
        let Some(call) = self.call.as_ref() else {
            return;
        };
        let (side, inv, tag) = match leg {
            LegRef::Trunk(_) => (
                Side::Public,
                &call.trunk.invite,
                &call.trunk.dialog.local_tag,
            ),
            LegRef::Device(_, i) => {
                let d = &call.devices[i];
                (Side::Private, &d.invite, &d.dialog.local_tag)
            }
        };
        let (inv, to) = (inv.clone(), call.leg(leg).map(|d| d.peer));
        let mut resp = util::response(&inv, status, (status > 100).then_some(tag.as_str()));
        if let Some(r) = reason {
            resp.reason = r.to_string();
        }
        if (101..300).contains(&status) {
            resp.headers.push("Contact", self.contact(side));
        }
        if (200..300).contains(&status) {
            resp.headers.push("Allow", util::ALLOW);
        }
        if let Some(s) = sdp {
            util::set_sdp(&mut resp.headers, &mut resp.body, s);
        }
        let Some(to) = to else { return };
        if (200..300).contains(&status) {
            let now = Instant::now();
            if let Some(c) = &mut self.call {
                c.ok_retx = Some(OkRetx {
                    side,
                    to,
                    bytes: resp.to_bytes(),
                    next: now + T1,
                    interval: T1,
                    until: now + transaction::TIMER_BF,
                });
            }
        }
        self.send_response(side, &inv, resp, to);
    }

    /// Send an in-dialog request (`BYE`) on `leg`, with the SBC's
    /// credentials on the trunk leg.
    fn leg_request(&mut self, leg: LegRef, method: Method) {
        let Some(call) = self.call.as_ref() else {
            return;
        };
        let Some(d) = call.leg(leg) else { return };
        let side = d.side;
        let (via, contact) = (self.via(side), self.contact(side));
        let t = self.config.trunk.clone();
        let Some(call) = self.call.as_mut() else {
            return;
        };
        let d = match leg {
            LegRef::Trunk(_) => &mut call.trunk.dialog,
            LegRef::Device(_, i) => &mut call.devices[i].dialog,
        };
        let peer = d.peer;
        let mut req = d.request(method, via, contact);
        if let (LegRef::Trunk(_), Some(a)) = (leg, &mut call.trunk_auth) {
            let (name, value) = a.answer(req.method.as_str(), &req.uri, t.auth_user(), &t.password);
            req.headers.push(name, value);
        }
        if let Some(ua) = t.user_agent.filter(|_| side == Side::Public) {
            req.headers.push("User-Agent", ua);
        }
        self.send_request(side, req, vec![peer], Purpose::InDialog(leg));
    }

    /// BYE a dialog a `2xx` established after its call was already over.
    pub(super) fn orphan_bye(&mut self, side: Side, inv: &Request, ok: &Response, src: SocketAddr) {
        let mut d = Dialog {
            side,
            peer: src,
            call_id: inv.headers.get("call-id").unwrap_or_default().to_string(),
            local: without_tag(inv.headers.get("from").unwrap_or_default()),
            local_tag: inv.headers.get("from").and_then(tag_of).unwrap_or_default(),
            remote: without_tag(ok.headers.get("to").unwrap_or_default()),
            remote_tag: None,
            target: inv.uri.clone(),
            routes: Vec::new(),
            cseq: cseq(&inv.headers).map_or(1, |(n, _)| n),
        };
        d.confirm(ok, src);
        let req = d.request(Method::Bye, self.via(side), String::new());
        debug!("hanging up a late answer from {src}");
        self.send_request(side, req, vec![src], Purpose::Fire);
    }

    // ── outgoing ─────────────────────────────────────────────────────────

    pub(super) fn outgoing_call(&mut self, inv: Request, src: SocketAddr) {
        let Some(device) = self.device_at(src).map(|r| r.device.clone()) else {
            warn!("private: INVITE from unregistered {src}");
            return self.reply(Side::Private, &inv, 403, src);
        };
        if self.call.is_some() {
            info!("device {device}: trunk busy, 486");
            return self.reply(Side::Private, &inv, 486, src);
        }
        if !self.trunk_ready(Instant::now()) {
            warn!("device {device}: trunk not registered, 503");
            return self.reply(Side::Private, &inv, 503, src);
        }
        let Some(number) = dialled_number(&inv) else {
            return self.reply(Side::Private, &inv, 404, src);
        };
        let id = self.next_call;
        let Some((relay, port)) = self.open_relay() else {
            return self.reply(Side::Private, &inv, 503, src);
        };
        self.next_call += 1;
        let t = &self.config.trunk;
        let target = if is_phone_number(&number) {
            format!("sip:{number}@{};user=phone", t.domain)
        } else {
            format!("sip:{number}@{}", t.domain)
        };
        let trunk_dialog = Dialog {
            side: Side::Public,
            peer: self.trunk_addrs()[0],
            call_id: util::new_call_id(self.advertised(Side::Public).ip()),
            local: format!("<{}>", t.aor()),
            local_tag: util::random_tag(),
            remote: format!("<{target}>"),
            remote_tag: None,
            target,
            routes: Vec::new(),
            cseq: 0,
        };
        info!("call {id}: {device} → {number}");
        self.call = Some(Call {
            id,
            direction: Direction::Outgoing,
            trunk: TrunkLeg {
                dialog: trunk_dialog,
                invite: inv.clone(),
                local_sdp: Vec::new(),
            },
            devices: vec![DeviceLeg {
                device,
                dialog: Dialog::uas(Side::Private, &inv, src),
                invite: inv.clone(),
                state: LegState::Trying,
                local_sdp: Vec::new(),
            }],
            relay,
            port,
            answered: false,
            trunk_auth: None,
            ok_retx: None,
            ringing_sent: false,
        });
        self.answer_invite(LegRef::Device(id, 0), 100, None, None);
        if util::has_sdp(&inv.headers, &inv.body) {
            self.seed_media(Side::Private, &inv.body, src);
        }
        let sdp = self.relay_sdp(Side::Public, &inv.body);
        let (via, contact) = (self.via(Side::Public), self.contact(Side::Public));
        let ua = self.config.trunk.user_agent.clone();
        let addrs = self.trunk_addrs();
        let Some(call) = self.call.as_mut() else {
            return;
        };
        let mut req = call.trunk.dialog.request(Method::Invite, via, contact);
        req.headers.push("Allow", util::ALLOW);
        if let Some(ua) = ua {
            req.headers.push("User-Agent", ua);
        }
        if util::has_sdp(&inv.headers, &inv.body) {
            util::set_sdp(&mut req.headers, &mut req.body, sdp.clone());
            call.trunk.local_sdp = sdp;
        }
        call.trunk.invite = req.clone();
        self.send_request(Side::Public, req, addrs, Purpose::Invite(LegRef::Trunk(id)));
    }

    /// A response to an INVITE sippr sent on `leg` (a timeout arrives as
    /// `408`).
    pub(super) fn on_invite_response(
        &mut self,
        leg: LegRef,
        inv: &Request,
        resp: &Response,
        src: SocketAddr,
    ) {
        let status = resp.status_code;
        let Some(call) = self.call.as_mut().filter(|c| c.id == leg.call()) else {
            return;
        };
        // Only the current INVITE of the leg counts (not one superseded by
        // an authenticated retry).
        let current = match leg {
            LegRef::Trunk(_) => &call.trunk.invite,
            LegRef::Device(_, i) => &call.devices[i].invite,
        };
        if top_via_branch(&current.headers) != top_via_branch(&inv.headers) || status == 100 {
            return;
        }
        let sdp = util::has_sdp(&resp.headers, &resp.body).then(|| resp.body.clone());
        match leg {
            LegRef::Trunk(id) => {
                if status < 300 && resp.headers.get("to").and_then(tag_of).is_some() {
                    call.trunk.dialog.confirm(resp, src);
                }
                if let Some(s) = &sdp {
                    self.seed_media(Side::Public, s, src);
                }
                let dev = LegRef::Device(id, 0);
                let fwd_sdp = sdp.map(|s| self.relay_sdp(Side::Private, &s));
                match status {
                    101..=199 => self.answer_invite(dev, status, Some(&resp.reason), fwd_sdp),
                    200..=299 => {
                        if let Some(c) = self.call.as_mut() {
                            c.answered = true;
                            c.devices[0].state = LegState::Answered;
                            if let Some(s) = &fwd_sdp {
                                c.devices[0].local_sdp = s.clone();
                            }
                        }
                        info!("call {id}: answered");
                        self.answer_invite(dev, 200, None, fwd_sdp);
                    }
                    _ => {
                        self.answer_invite(dev, status, Some(&resp.reason), None);
                        self.end_call(&format!("{status} {}", resp.reason));
                    }
                }
            }
            LegRef::Device(id, i) => self.on_device_invite_response(id, i, resp, sdp, src),
        }
    }

    // ── incoming ─────────────────────────────────────────────────────────

    pub(super) fn incoming_call(&mut self, inv: Request, src: SocketAddr) {
        if self.call.is_some() {
            info!("incoming call while busy: 486");
            return self.reply(Side::Public, &inv, 486, src);
        }
        let now = Instant::now();
        let devices: Vec<(String, String, SocketAddr)> = self
            .state
            .active(now)
            .filter_map(|r| {
                Some((
                    r.device.clone(),
                    r.contact_uri.clone(),
                    r.contact_observed.parse().ok()?,
                ))
            })
            .collect();
        if devices.is_empty() {
            info!("incoming call: no device registered, 480");
            return self.reply(Side::Public, &inv, 480, src);
        }
        let id = self.next_call;
        let Some((relay, port)) = self.open_relay() else {
            return self.reply(Side::Public, &inv, 503, src);
        };
        self.next_call += 1;
        let from = inv.headers.get("from").unwrap_or_default().to_string();
        let caller = self.caller_for_device(&from);
        info!(
            "call {id}: incoming from {}, ringing {}",
            without_tag(&from),
            devices
                .iter()
                .map(|d| d.0.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        let private_ip = self.private.addr.ip();
        let legs: Vec<DeviceLeg> = devices
            .iter()
            .map(|(device, contact, addr)| DeviceLeg {
                device: device.clone(),
                dialog: Dialog {
                    side: Side::Private,
                    peer: *addr,
                    call_id: util::new_call_id(private_ip),
                    local: caller.clone(),
                    local_tag: util::random_tag(),
                    remote: format!("<{contact}>"),
                    remote_tag: None,
                    target: contact.clone(),
                    routes: Vec::new(),
                    cseq: 0,
                },
                invite: inv.clone(),
                state: LegState::Trying,
                local_sdp: Vec::new(),
            })
            .collect();
        self.call = Some(Call {
            id,
            direction: Direction::Incoming,
            trunk: TrunkLeg {
                dialog: Dialog::uas(Side::Public, &inv, src),
                invite: inv.clone(),
                local_sdp: Vec::new(),
            },
            devices: legs,
            relay,
            port,
            answered: false,
            trunk_auth: None,
            ok_retx: None,
            ringing_sent: false,
        });
        self.answer_invite(LegRef::Trunk(id), 100, None, None);
        let offer = util::has_sdp(&inv.headers, &inv.body);
        if offer {
            self.seed_media(Side::Public, &inv.body, src);
        }
        let sdp = self.relay_sdp(Side::Private, &inv.body);
        for i in 0..devices.len() {
            let (via, contact) = (self.via(Side::Private), self.contact(Side::Private));
            let Some(call) = self.call.as_mut() else {
                return;
            };
            let leg = &mut call.devices[i];
            let mut req = leg.dialog.request(Method::Invite, via, contact);
            req.headers.push("Allow", util::ALLOW);
            if offer {
                util::set_sdp(&mut req.headers, &mut req.body, sdp.clone());
                leg.local_sdp = sdp.clone();
            }
            leg.invite = req.clone();
            let peer = leg.dialog.peer;
            self.send_request(
                Side::Private,
                req,
                vec![peer],
                Purpose::Invite(LegRef::Device(id, i)),
            );
        }
    }

    fn on_device_invite_response(
        &mut self,
        id: u64,
        i: usize,
        resp: &Response,
        sdp: Option<Vec<u8>>,
        src: SocketAddr,
    ) {
        let status = resp.status_code;
        let Some(call) = self.call.as_mut() else {
            return;
        };
        let won = call.devices[i].state == LegState::Answered;
        if (200..300).contains(&status) && call.answered && !won {
            // Another device answered first (this one may already have been
            // cancelled, the CANCEL crossing its 200): hang it up.
            call.devices[i].dialog.confirm(resp, src);
            call.devices[i].state = LegState::Failed(0);
            debug!(
                "call {id}: {} answered too late, hanging up",
                call.devices[i].device
            );
            self.leg_request(LegRef::Device(id, i), Method::Bye);
            return;
        }
        if call.devices[i].state == LegState::Failed(0) {
            return;
        }
        match status {
            101..=199 => {
                call.devices[i].state = LegState::Ringing;
                if !call.ringing_sent && !call.answered {
                    call.ringing_sent = true;
                    self.answer_invite(LegRef::Trunk(id), 180, None, None);
                }
            }
            200..=299 => {
                call.answered = true;
                call.devices[i].state = LegState::Answered;
                call.devices[i].dialog.confirm(resp, src);
                let winner = call.devices[i].device.clone();
                let others: Vec<Request> = call
                    .devices
                    .iter_mut()
                    .enumerate()
                    .filter(|(j, d)| {
                        *j != i && matches!(d.state, LegState::Trying | LegState::Ringing)
                    })
                    .map(|(_, d)| {
                        d.state = LegState::Failed(0);
                        d.invite.clone()
                    })
                    .collect();
                for inv in &others {
                    self.cancel_invite(inv);
                }
                if let Some(s) = &sdp {
                    self.seed_media(Side::Private, s, src);
                }
                let fwd = sdp.map(|s| self.relay_sdp(Side::Public, &s));
                if let (Some(c), Some(s)) = (self.call.as_mut(), &fwd) {
                    c.trunk.local_sdp = s.clone();
                }
                info!("call {id}: answered by {winner}");
                self.answer_invite(LegRef::Trunk(id), 200, None, fwd);
            }
            _ => {
                if !matches!(call.devices[i].state, LegState::Failed(_)) {
                    debug!(
                        "call {id}: device {} answered {status}",
                        call.devices[i].device
                    );
                }
                call.devices[i].state = LegState::Failed(status);
                let all_failed = call
                    .devices
                    .iter()
                    .all(|d| matches!(d.state, LegState::Failed(_)));
                if all_failed && !call.answered {
                    let busy = call
                        .devices
                        .iter()
                        .any(|d| matches!(d.state, LegState::Failed(486 | 600)));
                    let final_status = if busy { 486 } else { 480 };
                    self.answer_invite(LegRef::Trunk(id), final_status, None, None);
                    self.end_call(&format!("no device answered ({final_status})"));
                }
            }
        }
    }

    // ── in-call requests ─────────────────────────────────────────────────

    /// The leg of the current call that `req` (received on `side`) belongs to.
    fn leg_of(&self, side: Side, req: &Request) -> Option<LegRef> {
        let call = self.call.as_ref()?;
        if call.trunk.dialog.matches(side, req) {
            return Some(LegRef::Trunk(call.id));
        }
        call.devices
            .iter()
            .position(|d| d.dialog.matches(side, req))
            .map(|i| LegRef::Device(call.id, i))
    }

    pub(super) fn on_cancel(&mut self, side: Side, req: Request, src: SocketAddr) {
        let branch = top_via_branch(&req.headers);
        let cid = req.headers.get("call-id");
        let leg = self.call.as_ref().and_then(|c| {
            let hit = |inv: &Request| {
                inv.headers.get("call-id") == cid && top_via_branch(&inv.headers) == branch
            };
            match (c.direction, side) {
                (Direction::Incoming, Side::Public) if hit(&c.trunk.invite) => {
                    Some(LegRef::Trunk(c.id))
                }
                (Direction::Outgoing, Side::Private) if hit(&c.devices[0].invite) => {
                    Some(LegRef::Device(c.id, 0))
                }
                _ => None,
            }
        });
        let Some(leg) = leg else {
            return self.reply(side, &req, 481, src);
        };
        self.reply(side, &req, 200, src);
        if self.call.as_ref().is_some_and(|c| c.answered) {
            return; // too late: the call is up
        }
        self.answer_invite(leg, 487, None, None);
        let invites: Vec<Request> = match self.call.as_ref() {
            Some(c) => match leg {
                LegRef::Trunk(_) => c.devices.iter().map(|d| d.invite.clone()).collect(),
                LegRef::Device(..) => vec![c.trunk.invite.clone()],
            },
            None => Vec::new(),
        };
        for inv in &invites {
            self.cancel_invite(inv);
        }
        self.end_call("cancelled by the caller");
    }

    pub(super) fn on_ack(&mut self, side: Side, req: &Request) {
        let Some(leg) = self.leg_of(side, req) else {
            return;
        };
        if let Some(c) = self.call_mut(leg.call()) {
            if c.ok_retx.as_ref().is_some_and(|r| r.side == side) {
                c.ok_retx = None;
            }
        }
    }

    pub(super) fn on_in_dialog(&mut self, side: Side, req: Request, src: SocketAddr) {
        let Some(leg) = self.leg_of(side, &req) else {
            return self.reply(side, &req, 481, src);
        };
        let id = leg.call();
        match req.method {
            Method::Bye => {
                self.reply(side, &req, 200, src);
                let other = self.call.as_ref().and_then(|c| match leg {
                    LegRef::Trunk(_) => c.bridged().map(|i| LegRef::Device(id, i)),
                    LegRef::Device(..) => Some(LegRef::Trunk(id)),
                });
                if let Some(o) = other {
                    self.leg_request(o, Method::Bye);
                }
                let who = if side == Side::Public {
                    "the far end"
                } else {
                    "the device"
                };
                self.end_call(&format!("hung up by {who}"));
            }
            Method::Invite => {
                // Session refresh or hold: re-point the relay, answer with
                // the SDP this leg already has.
                if util::has_sdp(&req.headers, &req.body) {
                    self.seed_media(side, &req.body, src);
                }
                let local = self.call.as_ref().map(|c| match leg {
                    LegRef::Trunk(_) => c.trunk.local_sdp.clone(),
                    LegRef::Device(_, i) => c.devices[i].local_sdp.clone(),
                });
                let tag = self
                    .call
                    .as_ref()
                    .and_then(|c| c.leg(leg))
                    .map(|d| d.local_tag.clone());
                let mut resp = util::response(&req, 200, tag.as_deref());
                resp.headers.push("Contact", self.contact(side));
                if let Some(s) = local.filter(|s| !s.is_empty()) {
                    util::set_sdp(&mut resp.headers, &mut resp.body, s);
                }
                self.send_response(side, &req, resp, src);
            }
            _ => self.reply(side, &req, 200, src),
        }
    }

    pub(super) fn call_timers(&mut self, now: Instant) {
        let Some(call) = self.call.as_mut() else {
            return;
        };
        if let Some(r) = &mut call.ok_retx {
            if r.until <= now {
                warn!("call {}: no ACK for our 200, hanging up", call.id);
                call.ok_retx = None;
                self.hang_up_all("no ACK");
                return;
            }
            if r.next <= now {
                r.interval = (r.interval * 2).min(T2);
                r.next = now + r.interval;
                let (side, to, bytes) = (r.side, r.to, r.bytes.clone());
                self.send(side, &bytes, to);
            }
        }
        if self
            .call
            .as_ref()
            .is_some_and(|c| c.relay.idle_deadline() <= now)
        {
            self.hang_up_all("no media");
        }
    }

    /// BYE every established leg (or reject/cancel a ringing call) and end it.
    pub(super) fn hang_up_all(&mut self, why: &str) {
        let Some(call) = self.call.as_ref() else {
            return;
        };
        let id = call.id;
        if call.answered {
            let mut legs = vec![LegRef::Trunk(id)];
            if let Some(i) = call.bridged() {
                legs.push(LegRef::Device(id, i));
            }
            for leg in legs {
                self.leg_request(leg, Method::Bye);
            }
        } else {
            match call.direction {
                Direction::Outgoing => {
                    let inv = call.trunk.invite.clone();
                    self.answer_invite(LegRef::Device(id, 0), 503, None, None);
                    self.cancel_invite(&inv);
                }
                Direction::Incoming => {
                    let invs: Vec<Request> = call.devices.iter().map(|d| d.invite.clone()).collect();
                    self.answer_invite(LegRef::Trunk(id), 480, None, None);
                    for inv in &invs {
                        self.cancel_invite(inv);
                    }
                }
            }
        }
        self.end_call(why);
    }
}

/// The number a device dialled: the Request-URI's user part (or `tel:`
/// number), visual separators removed.
fn dialled_number(inv: &Request) -> Option<String> {
    let raw = match Uri::parse(&inv.uri).ok()? {
        Uri::Tel(t) => t.number()?.to_string(),
        Uri::Sip(s) => s.user()?.to_string(),
        _ => return None,
    };
    let n: String = raw.chars().filter(|c| !"-.() ".contains(*c)).collect();
    (!n.is_empty()).then_some(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dialled_numbers() {
        let inv = |uri: &str| Request {
            method: Method::Invite,
            uri: uri.to_string(),
            version: "SIP/2.0".into(),
            headers: Headers::default(),
            body: Vec::new(),
        };
        assert_eq!(
            dialled_number(&inv("sip:0015550100200@192.168.1.1;user=phone")).as_deref(),
            Some("0015550100200")
        );
        assert_eq!(
            dialled_number(&inv("tel:+1-555-010")).as_deref(),
            Some("+1555010")
        );
        assert!(dialled_number(&inv("sip:192.168.1.1")).is_none());
        assert!(is_phone_number("+1*1#"));
        assert!(!is_phone_number("alice"));
    }
}
