//! HTTP digest authentication for SIP (RFC 2617 / RFC 3261 §22), MD5 only:
//! answering a challenge as a client (the trunk) and issuing and checking
//! challenges as a server (the local registrar).

use std::fmt::Write as _;

use md5::{Digest, Md5};

/// A parsed `WWW-Authenticate` / `Proxy-Authenticate` challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub realm: String,
    pub nonce: String,
    pub opaque: Option<String>,
    /// `qop=auth` offered (we never use `auth-int`).
    pub qop_auth: bool,
    pub algorithm: Option<String>,
}

/// Parsed `Authorization` / `Proxy-Authorization` credentials.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    pub username: String,
    pub realm: String,
    pub nonce: String,
    pub uri: String,
    pub response: String,
    pub qop: Option<String>,
    pub nc: Option<String>,
    pub cnonce: Option<String>,
}

fn md5_hex(s: &str) -> String {
    let mut out = String::with_capacity(32);
    for b in Md5::digest(s.as_bytes()) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// `key=value` / `key="value"` parameters after the `Digest` scheme.
fn params(header: &str) -> Option<Vec<(String, String)>> {
    let rest = header.trim();
    let (scheme, rest) = rest.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("digest") {
        return None;
    }
    let mut out = Vec::new();
    let mut chars = rest.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| c.is_whitespace() || *c == ',') {
            chars.next();
        }
        let key: String = chars.by_ref().take_while(|c| *c != '=').collect();
        let key = key.trim().to_ascii_lowercase();
        if key.is_empty() {
            break;
        }
        let mut val = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => val.extend(chars.next()),
                    '"' => break,
                    c => val.push(c),
                }
            }
        } else {
            val = chars.by_ref().take_while(|c| *c != ',').collect();
            val = val.trim().to_string();
        }
        out.push((key, val));
    }
    Some(out)
}

fn get(p: &[(String, String)], k: &str) -> Option<String> {
    p.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone())
}

impl Challenge {
    pub fn parse(header: &str) -> Option<Self> {
        let p = params(header)?;
        let algorithm = get(&p, "algorithm");
        if algorithm
            .as_deref()
            .is_some_and(|a| !a.eq_ignore_ascii_case("md5"))
        {
            return None;
        }
        Some(Self {
            realm: get(&p, "realm")?,
            nonce: get(&p, "nonce")?,
            opaque: get(&p, "opaque"),
            qop_auth: get(&p, "qop")
                .is_some_and(|q| q.split(',').any(|t| t.trim().eq_ignore_ascii_case("auth"))),
            algorithm,
        })
    }

    /// The header value of this challenge (server side).
    pub fn to_header(&self) -> String {
        let mut s = format!(
            "Digest realm=\"{}\", nonce=\"{}\", algorithm=MD5",
            self.realm, self.nonce
        );
        if self.qop_auth {
            s.push_str(", qop=\"auth\"");
        }
        if let Some(o) = &self.opaque {
            let _ = write!(s, ", opaque=\"{o}\"");
        }
        s
    }

    /// Answer this challenge for `method uri` (client side). `nc` counts the
    /// uses of this nonce, starting at 1.
    pub fn answer(&self, method: &str, uri: &str, user: &str, password: &str, nc: u32) -> String {
        let ha1 = md5_hex(&format!("{user}:{}:{password}", self.realm));
        let ha2 = md5_hex(&format!("{method}:{uri}"));
        let mut s = format!(
            "Digest username=\"{user}\", realm=\"{}\", nonce=\"{}\", uri=\"{uri}\"",
            self.realm, self.nonce
        );
        let response = if self.qop_auth {
            let nc = format!("{nc:08x}");
            let cnonce = format!("{:016x}", crate::sip::util::random_u64());
            let _ = write!(s, ", qop=auth, nc={nc}, cnonce=\"{cnonce}\"");
            md5_hex(&format!("{ha1}:{}:{nc}:{cnonce}:auth:{ha2}", self.nonce))
        } else {
            md5_hex(&format!("{ha1}:{}:{ha2}", self.nonce))
        };
        let _ = write!(s, ", response=\"{response}\", algorithm=MD5");
        if let Some(o) = &self.opaque {
            let _ = write!(s, ", opaque=\"{o}\"");
        }
        s
    }
}

impl Credentials {
    pub fn parse(header: &str) -> Option<Self> {
        let p = params(header)?;
        Some(Self {
            username: get(&p, "username")?,
            realm: get(&p, "realm")?,
            nonce: get(&p, "nonce")?,
            uri: get(&p, "uri")?,
            response: get(&p, "response")?,
            qop: get(&p, "qop"),
            nc: get(&p, "nc"),
            cnonce: get(&p, "cnonce"),
        })
    }

    /// Whether these credentials prove knowledge of `password` for `method`.
    pub fn verify(&self, method: &str, password: &str) -> bool {
        let ha1 = md5_hex(&format!("{}:{}:{password}", self.username, self.realm));
        let ha2 = md5_hex(&format!("{method}:{}", self.uri));
        let expect = match (&self.qop, &self.nc, &self.cnonce) {
            (Some(q), Some(nc), Some(cn)) if q.eq_ignore_ascii_case("auth") => {
                md5_hex(&format!("{ha1}:{}:{nc}:{cn}:auth:{ha2}", self.nonce))
            }
            (None, _, _) => md5_hex(&format!("{ha1}:{}:{ha2}", self.nonce)),
            _ => return false,
        };
        expect.eq_ignore_ascii_case(&self.response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc2617_example_response() {
        // RFC 2617 §3.5, with the method/URI of the example.
        let c = Credentials {
            username: "Mufasa".into(),
            realm: "testrealm@host.com".into(),
            nonce: "dcd98b7102dd2f0e8b11d0f600bfb0c093".into(),
            uri: "/dir/index.html".into(),
            response: "6629fae49393a05397450978507c4ef1".into(),
            qop: Some("auth".into()),
            nc: Some("00000001".into()),
            cnonce: Some("0a4f113b".into()),
        };
        assert!(c.verify("GET", "Circle Of Life"));
        assert!(!c.verify("GET", "wrong"));
    }

    #[test]
    fn parses_the_provider_challenge() {
        let c = Challenge::parse(
            r#"Digest realm="ims.example.net",nonce="AAAAAAAAAAAAAAAAAAAAAA==",algorithm=MD5,qop="auth""#,
        )
        .unwrap();
        assert_eq!(c.realm, "ims.example.net");
        assert_eq!(c.nonce, "AAAAAAAAAAAAAAAAAAAAAA==");
        assert!(c.qop_auth);
    }

    #[test]
    fn client_answer_verifies_on_the_server() {
        for qop in [true, false] {
            let ch = Challenge {
                realm: "sippr".into(),
                nonce: "abc123".into(),
                opaque: None,
                qop_auth: qop,
                algorithm: None,
            };
            let hdr = ch.answer("REGISTER", "sip:sippr.local", "phone1", "s3cret", 1);
            let cr = Credentials::parse(&hdr).unwrap();
            assert_eq!(cr.username, "phone1");
            assert_eq!(cr.nonce, "abc123");
            assert!(cr.verify("REGISTER", "s3cret"), "qop={qop}: {hdr}");
            assert!(!cr.verify("REGISTER", "other"));
            assert!(!cr.verify("INVITE", "s3cret"));
        }
    }

    #[test]
    fn parses_phone1_credentials() {
        let cr = Credentials::parse(
            r#"Digest username="+15550100100", realm="ims.example.net", qop=auth, algorithm=MD5, uri="sip:ims.example.net", nonce="AAAAAAAAAAAAAAAAAAAAAA==", nc=00000001, cnonce="0123456789abcdef0123456789abcdef", response="00112233445566778899aabbccddeeff""#,
        )
        .unwrap();
        assert_eq!(cr.username, "+15550100100");
        assert_eq!(cr.uri, "sip:ims.example.net");
        assert_eq!(cr.nc.as_deref(), Some("00000001"));
    }

    #[test]
    fn rejects_non_digest_and_non_md5() {
        assert!(Challenge::parse("Basic realm=\"x\"").is_none());
        assert!(Challenge::parse("Digest realm=\"x\", nonce=\"n\", algorithm=SHA-256").is_none());
    }
}
