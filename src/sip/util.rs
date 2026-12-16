//! Stateless SIP helpers: identifiers, header access, and the requests and
//! responses a UA builds (responses, CANCEL, ACK).

use std::{
    collections::hash_map::RandomState,
    hash::BuildHasher,
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock,
    },
};

use super::message::{
    status_reason, Headers, Method, Request, Response, SipContact, SipHeaderAddr,
};
use sip_header::HeaderParse;

/// Methods sippr accepts, advertised in `Allow`.
pub(crate) const ALLOW: &str = "INVITE, ACK, CANCEL, BYE, OPTIONS, INFO, UPDATE, NOTIFY, MESSAGE";

/// An unpredictable 64-bit value: a counter hashed with SipHash under a key
/// the OS randomises once per process (std's `RandomState`). Unique per call,
/// and not guessable from earlier values without the key.
pub(crate) fn random_u64() -> u64 {
    static KEY: OnceLock<RandomState> = OnceLock::new();
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    KEY.get_or_init(RandomState::new)
        .hash_one(COUNTER.fetch_add(1, Ordering::Relaxed))
}

/// 8-hex-char dialog tag.
pub(crate) fn random_tag() -> String {
    format!("{:08x}", random_u64() as u32)
}

/// A fresh RFC 3261 Via branch.
pub(crate) fn new_branch() -> String {
    format!("z9hG4bK{:016x}", random_u64())
}

/// A fresh Call-ID on `host`.
pub(crate) fn new_call_id(host: IpAddr) -> String {
    format!("{:016x}@{host}", random_u64())
}

/// `CSeq` as `(number, METHOD)`.
pub(crate) fn cseq(headers: &Headers) -> Option<(u32, String)> {
    let mut it = headers.get("cseq")?.split_whitespace();
    let n = it.next()?.parse().ok()?;
    Some((n, it.next()?.to_ascii_uppercase()))
}

pub(crate) fn cseq_method(headers: &Headers) -> String {
    cseq(headers).map(|(_, m)| m).unwrap_or_default()
}

/// The `tag` parameter of a `From`/`To` value.
pub(crate) fn tag_of(v: &str) -> Option<String> {
    SipHeaderAddr::parse(v).ok()?.tag().map(str::to_string)
}

/// A `From`/`To` value without its `tag` parameter, otherwise verbatim.
pub(crate) fn without_tag(v: &str) -> String {
    let lower = v.to_ascii_lowercase();
    let after = lower.rfind('>').unwrap_or(0);
    let Some(rel) = lower[after..].find(";tag=") else {
        return v.trim().to_string();
    };
    let start = after + rel;
    let end = v[start + 1..].find(';').map_or(v.len(), |i| start + 1 + i);
    format!("{}{}", &v[..start], &v[end..]).trim().to_string()
}

/// `value;tag=tag`.
pub(crate) fn with_tag(v: &str, tag: &str) -> String {
    format!("{v};tag={tag}")
}

/// The URI of the first `Contact` entry.
pub(crate) fn contact_uri(headers: &Headers) -> Option<String> {
    let c = SipContact::parse(headers.get("contact")?).ok()?;
    Some(c.entries().first()?.uri().to_string())
}

/// A request inside a dialog: its `To` carries a tag.
pub(crate) fn in_dialog(req: &Request) -> bool {
    req.headers.get("to").and_then(tag_of).is_some()
}

/// Whether a message carries an SDP body.
pub(crate) fn has_sdp(headers: &Headers, body: &[u8]) -> bool {
    !body.is_empty()
        && headers
            .get("content-type")
            .is_some_and(|t| t.trim().to_ascii_lowercase().starts_with("application/sdp"))
}

/// A response to `req` echoing its Vias, From, Call-ID and CSeq; `To` gains
/// `to_tag` unless it already has one (a `100 Trying` passes `None`).
pub(crate) fn response(req: &Request, status: u16, to_tag: Option<&str>) -> Response {
    let mut headers = Headers::default();
    for via in req.headers.get_all("via") {
        headers.push("Via", via);
    }
    for name in ["From", "Call-ID", "CSeq"] {
        if let Some(v) = req.headers.get(&name.to_ascii_lowercase()) {
            headers.push(name, v);
        }
    }
    if let Some(to) = req.headers.get("to") {
        match to_tag {
            Some(t) if tag_of(to).is_none() => headers.push("To", with_tag(to, t)),
            _ => headers.push("To", to),
        }
    }
    Response {
        version: "SIP/2.0".to_string(),
        status_code: status,
        reason: status_reason(status).to_string(),
        headers,
        body: Vec::new(),
    }
}

/// Attach an SDP body.
pub(crate) fn set_sdp(headers: &mut Headers, body: &mut Vec<u8>, sdp: Vec<u8>) {
    headers.remove_all("content-type");
    headers.push("Content-Type", "application/sdp");
    *body = sdp;
}

/// The CANCEL for a sent INVITE (RFC 3261 §9.1): same Request-URI, top Via,
/// From, To, Call-ID, Route and CSeq number.
pub(crate) fn build_cancel(inv: &Request) -> Request {
    let mut headers = Headers::default();
    for name in ["Via", "From", "To", "Call-ID"] {
        if let Some(v) = inv.headers.get(&name.to_ascii_lowercase()) {
            headers.push(name, v);
        }
    }
    for r in inv.headers.get_all("route") {
        headers.push("Route", r);
    }
    let n = cseq(&inv.headers).map_or(1, |(n, _)| n);
    headers.push("CSeq", format!("{n} CANCEL"));
    headers.push("Max-Forwards", "70");
    Request {
        method: Method::Cancel,
        uri: inv.uri.clone(),
        version: inv.version.clone(),
        headers,
        body: Vec::new(),
    }
}

/// The ACK for a final response to a sent INVITE. For a non-2xx it belongs
/// to the INVITE's transaction (same branch and Request-URI, RFC 3261
/// §17.1.1.3); for a 2xx it is a new in-dialog request to the remote target
/// with its own branch and the INVITE's credentials (§13.2.2.4).
pub(crate) fn build_ack(inv: &Request, resp: &Response) -> Request {
    let ok = (200..300).contains(&resp.status_code);
    let mut headers = Headers::default();
    if let Some(via) = inv.headers.get("via") {
        let via = match (ok, super::message::top_via_branch(&inv.headers)) {
            (true, Some(b)) => via.replace(&b, &new_branch()),
            _ => via.to_string(),
        };
        headers.push("Via", via);
    }
    headers.push("Max-Forwards", "70");
    for name in ["From", "Call-ID"] {
        if let Some(v) = inv.headers.get(&name.to_ascii_lowercase()) {
            headers.push(name, v);
        }
    }
    if let Some(to) = resp.headers.get("to") {
        headers.push("To", to);
    }
    let n = cseq(&inv.headers).map_or(1, |(n, _)| n);
    headers.push("CSeq", format!("{n} ACK"));
    let uri = if ok {
        for r in reversed_record_routes(&resp.headers) {
            headers.push("Route", r);
        }
        for name in ["Authorization", "Proxy-Authorization"] {
            if let Some(v) = inv.headers.get(&name.to_ascii_lowercase()) {
                headers.push(name, v);
            }
        }
        contact_uri(&resp.headers).unwrap_or_else(|| inv.uri.clone())
    } else {
        for r in inv.headers.get_all("route") {
            headers.push("Route", r);
        }
        inv.uri.clone()
    };
    Request {
        method: Method::Ack,
        uri,
        version: inv.version.clone(),
        headers,
        body: Vec::new(),
    }
}

/// Extract `Record-Route` entries in reverse order (splitting folded
/// comma-separated header values outside `<>` and `""`).
pub(crate) fn reversed_record_routes(headers: &Headers) -> Vec<String> {
    let mut out = Vec::new();
    for line in headers.get_all("record-route") {
        let (mut in_angles, mut in_quotes, mut escaped) = (false, false, false);
        let mut start = 0;
        for (i, c) in line.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            match c {
                '\\' if in_quotes => escaped = true,
                '"' => in_quotes = !in_quotes,
                '<' if !in_quotes => in_angles = true,
                '>' if !in_quotes => in_angles = false,
                ',' if !in_quotes && !in_angles => {
                    let item = line[start..i].trim();
                    if !item.is_empty() {
                        out.push(item.to_string());
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
        let item = line[start..].trim();
        if !item.is_empty() {
            out.push(item.to_string());
        }
    }
    out.reverse();
    out
}

/// Pretty-print a raw SIP datagram for `--sip-log`: every line of the message
/// is tab-indented, so a multi-line packet stays readable beneath the
/// "Received from"/"Sent to" header line that precedes it in the log.
pub(crate) fn pretty_sip(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(|line| format!("\t{line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip::message::SipMessage;

    fn req(raw: &str) -> Request {
        let SipMessage::Request(r) = SipMessage::parse(raw.as_bytes()).unwrap() else {
            unreachable!()
        };
        r
    }

    #[test]
    fn random_values_are_distinct() {
        let vals: std::collections::HashSet<u64> = (0..10_000).map(|_| random_u64()).collect();
        assert_eq!(vals.len(), 10_000);
        assert_ne!(new_branch(), new_branch());
    }

    #[test]
    fn tag_helpers() {
        let v = r#""+1555" <sip:+1@ims.example.net>;tag=1234567890"#;
        assert_eq!(tag_of(v).as_deref(), Some("1234567890"));
        assert_eq!(without_tag(v), r#""+1555" <sip:+1@ims.example.net>"#);
        let tel = "<tel:05550100200;noa=national;xa=1>;tag=farend01;x=1";
        assert_eq!(without_tag(tel), "<tel:05550100200;noa=national;xa=1>;x=1");
        assert_eq!(without_tag("<sip:a@b>"), "<sip:a@b>");
    }

    #[test]
    fn response_adds_tag_once() {
        let r = req("INVITE sip:a@b SIP/2.0\r\nVia: SIP/2.0/UDP 1.2.3.4;branch=z9hG4bK1\r\nFrom: <sip:x@y>;tag=f\r\nTo: <sip:a@b>\r\nCall-ID: c\r\nCSeq: 1 INVITE\r\n\r\n");
        let resp = response(&r, 180, Some("t1"));
        assert_eq!(resp.headers.get("to"), Some("<sip:a@b>;tag=t1"));
        assert_eq!(response(&r, 100, None).headers.get("to"), Some("<sip:a@b>"));
    }

    #[test]
    fn acks_follow_rfc3261() {
        let inv = req("INVITE sip:bob@b SIP/2.0\r\nVia: SIP/2.0/UDP 1.2.3.4:5060;branch=z9hG4bKabc;rport\r\nFrom: <sip:a@b>;tag=f\r\nTo: <sip:bob@b>\r\nCall-ID: c\r\nCSeq: 2 INVITE\r\nProxy-Authorization: Digest x\r\n\r\n");
        let SipMessage::Response(busy) = SipMessage::parse(b"SIP/2.0 486 Busy Here\r\nVia: SIP/2.0/UDP 1.2.3.4:5060;branch=z9hG4bKabc\r\nTo: <sip:bob@b>;tag=t\r\nCSeq: 2 INVITE\r\n\r\n").unwrap() else { unreachable!() };
        let ack = build_ack(&inv, &busy);
        assert_eq!(ack.uri, "sip:bob@b");
        assert!(ack.headers.get("via").unwrap().contains("z9hG4bKabc"));
        assert_eq!(ack.headers.get("cseq"), Some("2 ACK"));
        assert_eq!(ack.headers.get("to"), Some("<sip:bob@b>;tag=t"));
        assert!(ack.headers.get("proxy-authorization").is_none());

        let SipMessage::Response(ok) = SipMessage::parse(b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 1.2.3.4:5060;branch=z9hG4bKabc\r\nTo: <sip:bob@b>;tag=t\r\nCSeq: 2 INVITE\r\nContact: <sip:10.0.0.1:5060;xp=1>\r\nRecord-Route: <sip:p1;lr>\r\nRecord-Route: <sip:p2;lr>\r\n\r\n").unwrap() else { unreachable!() };
        let ack = build_ack(&inv, &ok);
        assert_eq!(ack.uri, "sip:10.0.0.1:5060;xp=1");
        assert!(!ack.headers.get("via").unwrap().contains("z9hG4bKabc"));
        assert_eq!(
            ack.headers.get_all("route").collect::<Vec<_>>(),
            ["<sip:p2;lr>", "<sip:p1;lr>"]
        );
        assert_eq!(ack.headers.get("proxy-authorization"), Some("Digest x"));

        let SipMessage::Response(folded) = SipMessage::parse(b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 1.2.3.4:5060;branch=z9hG4bKabc\r\nTo: <sip:bob@b>;tag=t\r\nCSeq: 2 INVITE\r\nContact: <sip:10.0.0.1:5060>\r\nRecord-Route: <sip:p1;lr>, \"P2, Inc\" <sip:p2;lr>\r\n\r\n").unwrap() else { unreachable!() };
        let ack = build_ack(&inv, &folded);
        assert_eq!(
            ack.headers.get_all("route").collect::<Vec<_>>(),
            ["\"P2, Inc\" <sip:p2;lr>", "<sip:p1;lr>"]
        );
    }

    #[test]
    fn pretty_sip_indents_every_line() {
        let msg = "INVITE sip:bob@example.com SIP/2.0\r\nCall-ID: abc123\r\n";
        assert_eq!(
            pretty_sip(msg.as_bytes()),
            "\tINVITE sip:bob@example.com SIP/2.0\n\tCall-ID: abc123"
        );
    }
}
