//! The local registrar: devices on the private interface REGISTER with their
//! own credentials (digest, `[[devices]]` in the config). A registered device
//! is trusted: its calls are recognised by the source address it registered
//! from, without further challenges.
//!
//! Nonces are stateless: `<unix time><keyed hash of time and source IP>`,
//! valid for [`NONCE_LIFE`].

use std::{
    hash::BuildHasher,
    net::SocketAddr,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use log::{info, warn};

use super::*;
use crate::{
    sip::{
        digest::{Challenge, Credentials},
        message::{SipContact, SipHeaderAddr},
        util,
    },
    state::Registration,
};
use sip_header::HeaderParse;

const NONCE_LIFE: u64 = 300;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Engine {
    fn nonce_at(&self, ts: u64, src: SocketAddr) -> String {
        let mac = self.nonce_key.hash_one((ts, src.ip()));
        format!("{ts:x}.{mac:016x}")
    }

    fn nonce_valid(&self, nonce: &str, src: SocketAddr) -> bool {
        let Some(ts) = nonce
            .split_once('.')
            .and_then(|(t, _)| u64::from_str_radix(t, 16).ok())
        else {
            return false;
        };
        unix_now().saturating_sub(ts) <= NONCE_LIFE && self.nonce_at(ts, src) == nonce
    }

    /// The registered device sending from `src`, if any.
    pub(super) fn device_at(&self, src: SocketAddr) -> Option<&Registration> {
        let key = src.to_string();
        self.state
            .active(Instant::now())
            .find(|r| r.contact_observed == key)
    }

    pub(super) fn on_device_register(&mut self, req: Request, src: SocketAddr) {
        let creds = req
            .headers
            .get("authorization")
            .and_then(Credentials::parse)
            .filter(|c| c.realm == self.config.registrar.realm);
        let Some(creds) = creds.filter(|c| self.nonce_valid(&c.nonce, src)) else {
            return self.challenge(&req, src);
        };
        let password = self
            .config
            .devices
            .iter()
            .find(|d| d.username == creds.username)
            .map(|d| d.password.clone());
        if !password.is_some_and(|pw| creds.verify("REGISTER", &pw)) {
            warn!(
                "private: REGISTER from {src}: bad credentials for {:?}",
                creds.username
            );
            return self.reply(Side::Private, &req, 403, src);
        }
        let device = creds.username;
        let header_expires: Option<u32> = req
            .headers
            .get("expires")
            .and_then(|v| v.trim().parse().ok());
        let contact = req.headers.get("contact").map(str::trim);
        let entry = match contact {
            Some("*") => {
                if header_expires != Some(0) {
                    return self.reply(Side::Private, &req, 400, src);
                }
                None
            }
            Some(v) => match SipContact::parse(v)
                .ok()
                .and_then(|c| c.entries().first().cloned())
            {
                Some(e) => Some(e),
                None => return self.reply(Side::Private, &req, 400, src),
            },
            None => {
                // A query: report the current binding.
                let current = self
                    .state
                    .get(&device)
                    .filter(|r| !r.is_expired(Instant::now()))
                    .map(|r| r.contact_uri.clone());
                let mut resp = util::response(&req, 200, Some(&util::random_tag()));
                if let Some(c) = current {
                    resp.headers.push("Contact", format!("<{c}>"));
                }
                return self.send_response(Side::Private, &req, resp, src);
            }
        };
        let expires = entry
            .as_ref()
            .and_then(|e| e.param("expires").flatten().and_then(|s| s.parse().ok()))
            .or(header_expires)
            .unwrap_or(DEFAULT_EXPIRES)
            .min(self.config.registrar.max_expires);
        let mut resp = util::response(&req, 200, Some(&util::random_tag()));
        match entry.filter(|_| expires > 0) {
            None => {
                if self.state.remove(&device) {
                    info!("device {device} unregistered (from {src})");
                }
            }
            Some(e) => {
                let uri = e.uri().to_string();
                let mut reg = Registration {
                    device: device.clone(),
                    contact_uri: uri.clone(),
                    contact_observed: src.to_string(),
                    expires_at: 0,
                    expires: 0,
                    user_agent: req.headers.get("user-agent").map(str::to_string),
                    deadline: Instant::now(),
                };
                reg.set_expiry(expires);
                let known = self
                    .state
                    .get(&device)
                    .is_some_and(|r| r.contact_observed == reg.contact_observed);
                self.state.upsert(reg);
                if !known {
                    info!("device {device} registered from {src} ({expires} s)");
                }
                resp.headers
                    .push("Contact", format!("<{uri}>;expires={expires}"));
            }
        }
        resp.headers.push("Expires", expires.to_string());
        self.send_response(Side::Private, &req, resp, src);
    }

    fn challenge(&mut self, req: &Request, src: SocketAddr) {
        let ch = Challenge {
            realm: self.config.registrar.realm.clone(),
            nonce: self.nonce_at(unix_now(), src),
            opaque: None,
            qop_auth: true,
            algorithm: None,
        };
        let mut resp = util::response(req, 401, Some(&util::random_tag()));
        resp.headers.push("WWW-Authenticate", ch.to_header());
        self.send_response(Side::Private, req, resp, src);
    }

    /// Our Contact on `side`: the trunk identity on the public side.
    pub(super) fn contact(&self, side: Side) -> String {
        let user = match side {
            Side::Public => self.config.trunk.username.as_str(),
            Side::Private => "sippr",
        };
        format!("<sip:{user}@{}>", self.advertised(side))
    }

    /// A device's display identity for an incoming call: the caller's number.
    pub(super) fn caller_for_device(&self, from: &str) -> String {
        let number = SipHeaderAddr::parse(from).ok().and_then(|a| {
            a.tel_uri()
                .and_then(|t| t.number().map(str::to_string))
                .or_else(|| a.sip_uri().and_then(|s| s.user().map(str::to_string)))
        });
        let number = number.unwrap_or_else(|| "anonymous".to_string());
        format!("\"{number}\" <sip:{number}@{}>", self.private.addr.ip())
    }
}

/// Lifetime of a device registration that asks for none.
const DEFAULT_EXPIRES: u32 = 3600;
