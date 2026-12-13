//! Minimal SIP message framing and header store built on `sip-header` and `sip-uri`.
//!
//! `sip-header` handles `obs-fold` continuation unfolding, compact header
//! name resolution (`v` -> `Via`, `m` -> `Contact`, etc.), and structured
//! `Via` / `Contact` / `name-addr` parsing.

use std::fmt;

use anyhow::{bail, Result};
pub use sip_header::{
    extract_request_line, HeaderParse, SipContact, SipHeader, SipHeaderAddr, SipMessageHeaders,
    SipVia,
};
pub use sip_uri::{Uri, UriParse};

/// Known SIP methods (plus `Other` for extensions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Method {
    Register,
    Invite,
    Ack,
    Bye,
    Cancel,
    Options,
    Info,
    Message,
    Other(String),
}

impl Method {
    pub fn parse(s: &str) -> Self {
        match s.to_ascii_uppercase().as_str() {
            "REGISTER" => Self::Register,
            "INVITE" => Self::Invite,
            "ACK" => Self::Ack,
            "BYE" => Self::Bye,
            "CANCEL" => Self::Cancel,
            "OPTIONS" => Self::Options,
            "INFO" => Self::Info,
            "MESSAGE" => Self::Message,
            _ => Self::Other(s.to_ascii_uppercase()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Register => "REGISTER",
            Self::Invite => "INVITE",
            Self::Ack => "ACK",
            Self::Bye => "BYE",
            Self::Cancel => "CANCEL",
            Self::Options => "OPTIONS",
            Self::Info => "INFO",
            Self::Message => "MESSAGE",
            Self::Other(s) => s.as_str(),
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical lookup key of a header name: the registered name in lower case
/// (compact forms expanded, `v` → `via`), else the name itself lower-cased.
/// Computed once per header, so lookups compare plain strings.
pub fn header_key(name: &str) -> String {
    match SipHeader::parse_name(name) {
        Ok(h) => h.as_str().to_ascii_lowercase(),
        Err(_) => name.to_ascii_lowercase(),
    }
}

/// One header line: the name as written (kept on the wire), its canonical
/// key, and the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    key: String,
    pub value: String,
}

/// Ordered list of SIP headers. Lookups take the *canonical lower-case* name
/// (`"call-id"`, `"via"`); compact and mixed-case wire names match too.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers(Vec<Header>);

impl Headers {
    fn header(name: String, value: String) -> Header {
        Header {
            key: header_key(&name),
            name,
            value,
        }
    }

    pub fn push(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.0.push(Self::header(name.into(), value.into()));
    }

    pub fn insert_top(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.0.insert(0, Self::header(name.into(), value.into()));
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|h| h.key == key)
            .map(|h| h.value.as_str())
    }

    /// The value of the first header `key`, for in-place rewriting.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut String> {
        self.0
            .iter_mut()
            .find(|h| h.key == key)
            .map(|h| &mut h.value)
    }

    pub fn get_all<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.0
            .iter()
            .filter(move |h| h.key == key)
            .map(|h| h.value.as_str())
    }

    pub fn remove_all(&mut self, key: &str) {
        self.0.retain(|h| h.key != key);
    }
}

#[derive(Debug, Clone)]
pub struct Request {
    pub method: Method,
    pub uri: String,
    pub version: String,
    pub headers: Headers,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Response {
    pub version: String,
    pub status_code: u16,
    pub reason: String,
    pub headers: Headers,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum SipMessage {
    Request(Request),
    Response(Response),
}

impl SipMessage {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let (head_bytes, body) = split_head_body(bytes)?;
        let head = std::str::from_utf8(head_bytes)?;
        let start = head
            .lines()
            .next()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .ok_or_else(|| anyhow::anyhow!("empty SIP message"))?;

        // `SipMessageHeaders` skips the start line and unfolds obs-fold rows.
        let parsed = SipMessageHeaders::new(head);
        let mut headers = Headers::default();
        for (name, val) in parsed.iter() {
            headers.push(name, val);
        }

        if let Some(rest) = start.strip_prefix("SIP/") {
            let mut parts = rest.splitn(3, ' ');
            let ver_num = parts.next().unwrap_or("2.0");
            let code_str = parts
                .next()
                .ok_or_else(|| anyhow::anyhow!("missing status code in {start:?}"))?;
            let status_code: u16 = code_str.parse()?;
            let reason = parts.next().unwrap_or("").to_string();
            Ok(Self::Response(Response {
                version: format!("SIP/{ver_num}"),
                status_code,
                reason,
                headers,
                body,
            }))
        } else {
            let rl = extract_request_line(head)?
                .ok_or_else(|| anyhow::anyhow!("malformed SIP request line: {start:?}"))?;
            Ok(Self::Request(Request {
                method: Method::parse(rl.method()),
                uri: rl.uri_text().to_string(),
                version: rl.version().to_string(),
                headers,
                body,
            }))
        }
    }
}

impl Request {
    pub fn to_bytes(&self) -> Vec<u8> {
        let start = format!("{} {} {}", self.method, self.uri, self.version);
        serialize_message(&start, &self.headers, &self.body)
    }
}

impl Response {
    pub fn to_bytes(&self) -> Vec<u8> {
        let start = format!("{} {} {}", self.version, self.status_code, self.reason);
        serialize_message(&start, &self.headers, &self.body)
    }
}

fn serialize_message(start_line: &str, headers: &Headers, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(start_line.len() + headers.0.len() * 40 + body.len() + 32);
    out.extend_from_slice(start_line.as_bytes());
    out.extend_from_slice(b"\r\n");
    let mut wrote_cl = false;
    for Header {
        name,
        key,
        value: val,
    } in &headers.0
    {
        if key == "content-length" {
            if !wrote_cl {
                out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
                wrote_cl = true;
            }
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(val.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if !wrote_cl {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

fn split_head_body(bytes: &[u8]) -> Result<(&[u8], Vec<u8>)> {
    if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
        return Ok((&bytes[..pos], bytes[pos + 4..].to_vec()));
    }
    if let Some(pos) = bytes.windows(2).position(|w| w == b"\n\n") {
        return Ok((&bytes[..pos], bytes[pos + 2..].to_vec()));
    }
    bail!("SIP message missing header/body separator")
}

/// Extract the top `Via` branch parameter using `sip-header`.
pub fn top_via_branch(headers: &Headers) -> Option<String> {
    let via_val = headers.get("via")?;
    let via = SipVia::parse(via_val).ok()?;
    via.entries().first()?.branch().map(str::to_string)
}

pub fn status_reason(code: u16) -> &'static str {
    match code {
        100 => "Trying",
        180 => "Ringing",
        183 => "Session Progress",
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        480 => "Temporarily Unavailable",
        481 => "Call/Transaction Does Not Exist",
        483 => "Too Many Hops",
        486 => "Busy Here",
        487 => "Request Terminated",
        500 => "Server Internal Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        603 => "Decline",
        _ => "Response",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tel_uri_natively() {
        let uri = Uri::parse("tel:+414471173122").unwrap();
        let Uri::Tel(tel) = uri else {
            panic!("expected Tel URI");
        };
        assert_eq!(tel.number(), Some("+414471173122"));
        assert_eq!(tel.to_string(), "tel:+414471173122");
    }

    #[test]
    fn serializer_recalculates_content_length() {
        let raw = b"INVITE sip:a@b SIP/2.0\r\nContent-Length: 999\r\n\r\nhello";
        let SipMessage::Request(msg) = SipMessage::parse(raw).unwrap() else {
            unreachable!()
        };
        let out = String::from_utf8(msg.to_bytes()).unwrap();
        assert!(out.contains("Content-Length: 5\r\n"));
        assert!(!out.contains("999"));
    }

    #[test]
    fn header_keys_are_canonical_and_wire_names_kept() {
        assert_eq!(header_key("v"), "via");
        assert_eq!(header_key("CALL-ID"), "call-id");
        assert_eq!(header_key("i"), "call-id");
        assert_eq!(header_key("X-Custom"), "x-custom");
        let raw = b"OPTIONS sip:a@b SIP/2.0\r\ni: abc\r\nl: 0\r\n\r\n";
        let SipMessage::Request(msg) = SipMessage::parse(raw).unwrap() else {
            unreachable!()
        };
        let out = String::from_utf8(msg.to_bytes()).unwrap();
        assert!(out.contains("\r\ni: abc\r\n"), "{out}");
    }

    #[test]
    fn compact_header_names_resolve() {
        let raw = b"INVITE sip:a@b SIP/2.0\r\nv: SIP/2.0/UDP 10.0.0.1:5060;branch=b1\r\nm: <sip:a@10.0.0.1>\r\nl: 0\r\n\r\n";
        let SipMessage::Request(req) = SipMessage::parse(raw).unwrap() else {
            panic!("expected request");
        };
        assert_eq!(top_via_branch(&req.headers).as_deref(), Some("b1"));
        assert_eq!(req.headers.get("contact"), Some("<sip:a@10.0.0.1>"));
    }

    #[test]
    fn every_status_sippr_sends_has_its_reason() {
        for code in [
            100, 180, 200, 400, 401, 403, 404, 405, 408, 480, 481, 486, 487, 503,
        ] {
            assert_ne!(status_reason(code), "Response", "{code}");
        }
    }
}
