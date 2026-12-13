//! SDP masquerading for the RTP relay: read a peer's media address, and
//! point an SDP body at the relay.

use std::net::IpAddr;

/// The first active media stream of an SDP body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdpMedia {
    /// Connection address: the stream's `c=`, else the session-level one.
    pub conn: Option<IpAddr>,
    pub rtp: u16,
    /// `a=rtcp:` port (RFC 3605), else `rtp + 1`.
    pub rtcp: u16,
    /// `a=rtcp:` address, when it names one.
    pub rtcp_ip: Option<IpAddr>,
}

/// SDP lines as `(type, value)` for `t=value` lines.
fn sdp_lines(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.lines()
        .filter_map(|l| l.trim_end_matches('\r').split_once('='))
}

/// Address of a `c=`/`o=`-style `… IN IP4 <addr>` value: its last field.
fn last_addr(v: &str) -> Option<IpAddr> {
    v.split_whitespace().last()?.split('/').next()?.parse().ok()
}

/// `a=rtcp:<port> [IN IP4 <addr>]` value (after `rtcp:`).
fn parse_rtcp_attr(v: &str) -> Option<(u16, Option<IpAddr>)> {
    let mut f = v.split_whitespace();
    let port = f.next()?.parse().ok()?;
    Some((port, f.nth(2).and_then(|a| a.parse().ok())))
}

/// Extract the first active (`port > 0`) media stream's RTP/RTCP addressing.
/// Per the offer/answer model (RFC 3264) this is the authoritative statement
/// of where the peer sends and receives media. `None` without such a stream.
pub fn sdp_media(body: &[u8]) -> Option<SdpMedia> {
    let text = std::str::from_utf8(body).ok()?;
    let mut session_conn = None;
    let mut found: Option<SdpMedia> = None;
    let mut in_first = false;
    for (t, v) in sdp_lines(text) {
        match t {
            "m" => {
                if found.is_some() {
                    break;
                }
                let port = v
                    .split_whitespace()
                    .nth(1)
                    .and_then(|p| p.split('/').next()?.parse().ok());
                if let Some(rtp) = port.filter(|p: &u16| *p > 0) {
                    found = Some(SdpMedia {
                        conn: session_conn,
                        rtp,
                        rtcp: rtp.wrapping_add(1),
                        rtcp_ip: None,
                    });
                    in_first = true;
                }
            }
            "c" if found.is_none() => session_conn = last_addr(v),
            "c" if in_first => found.as_mut()?.conn = last_addr(v),
            "a" if in_first => {
                if let Some((port, ip)) = v.strip_prefix("rtcp:").and_then(parse_rtcp_attr) {
                    let m = found.as_mut()?;
                    m.rtcp = port;
                    m.rtcp_ip = ip;
                }
            }
            _ => {}
        }
    }
    found
}

/// Masquerade an SDP body: every `c=`, `o=` and `a=rtcp:` address becomes
/// `ip`. With a relay port, the first active `m=` stream is pointed at it
/// (and its `a=rtcp:` at `port + 1`), while every further active stream is
/// disabled (port 0): the relay carries one stream, so no other may keep a
/// private address or share the relay's port. All other lines pass verbatim.
pub fn rewrite_sdp(body: &mut Vec<u8>, ip: IpAddr, media_port: Option<u16>) {
    let Ok(text) = std::str::from_utf8(body) else {
        return;
    };
    let ver = if ip.is_ipv4() { "IP4" } else { "IP6" };
    let mut out = String::with_capacity(text.len() + 16);
    // Port of the current m= section: Some(relay) for the relayed stream.
    let mut relayed: Option<u16> = None;
    let mut seen_active = false;
    for line in text.lines().map(|l| l.trim_end_matches('\r')) {
        if line.is_empty() {
            continue;
        }
        let Some((t, v)) = line.split_once('=') else {
            out.push_str(line);
            out.push_str("\r\n");
            continue;
        };
        let replaced = match t {
            "c" => Some(format!("c=IN {ver} {ip}")),
            "o" => {
                let f: Vec<&str> = v.split_whitespace().collect();
                if f.len() >= 6 {
                    let prefix = f[..f.len() - 3].join(" ");
                    Some(format!("o={prefix} IN {ver} {ip}"))
                } else {
                    Some(format!("o=- 0 0 IN {ver} {ip}"))
                }
            }
            "m" => {
                let mut f: Vec<String> = v.split_whitespace().map(str::to_string).collect();
                let active = f.get(1).is_some_and(|p| p != "0");
                relayed = None;
                match media_port {
                    Some(port) if active && f.len() > 1 => {
                        f[1] = if seen_active {
                            "0".into()
                        } else {
                            port.to_string()
                        };
                        if !seen_active {
                            relayed = Some(port);
                        }
                        seen_active = true;
                        Some(format!("m={}", f.join(" ")))
                    }
                    _ => None,
                }
            }
            "a" => v
                .strip_prefix("rtcp:")
                .and_then(parse_rtcp_attr)
                .map(|(port, _)| {
                    let port = match (media_port, relayed) {
                        (None, _) => port,
                        (Some(_), Some(p)) => p.wrapping_add(1),
                        (Some(_), None) => 0,
                    };
                    format!("a=rtcp:{port} IN {ver} {ip}")
                }),
            _ => None,
        };
        out.push_str(replaced.as_deref().unwrap_or(line));
        out.push_str("\r\n");
    }
    *body = out.into_bytes();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sdp_rewrite_c_and_o_lines() {
        let mut body = b"v=0\r\no=alice 123 46 IN IP4 10.0.0.10\r\ns=-\r\nc=IN IP4 10.0.0.10\r\nm=audio 4000 RTP/AVP 0\r\n".to_vec();
        rewrite_sdp(&mut body, "203.0.113.7".parse().unwrap(), None);
        let text = String::from_utf8(body).unwrap();
        assert!(text.contains("c=IN IP4 203.0.113.7\r\n"));
        assert!(text.contains("o=alice 123 46 IN IP4 203.0.113.7\r\n"));
        assert!(text.contains("m=audio 4000 RTP/AVP 0\r\n"));
    }
    fn media(body: &[u8]) -> Option<(String, u16, u16)> {
        sdp_media(body).map(|m| {
            (
                m.conn.map(|c| c.to_string()).unwrap_or_default(),
                m.rtp,
                m.rtcp,
            )
        })
    }
    #[test]
    fn sdp_media_extracts_c_m_and_rtcp() {
        let body = b"v=0\r\no=- 1 2 IN IP4 10.0.0.5\r\ns=-\r\nc=IN IP4 10.0.0.5\r\nm=audio 18606 RTP/AVP 8\r\n";
        assert_eq!(media(body), Some(("10.0.0.5".into(), 18606, 18607)));
        let body = b"v=0\r\nc=IN IP4 10.0.0.5\r\nm=audio 4000 RTP/AVP 0\r\na=rtcp:4005 IN IP4 10.0.0.6\r\n";
        let m = sdp_media(body).unwrap();
        assert_eq!(
            (m.rtcp, m.rtcp_ip),
            (4005, Some("10.0.0.6".parse().unwrap()))
        );
    }
    #[test]
    fn sdp_media_missing_c_has_no_conn() {
        let body = b"v=0\r\ns=-\r\nm=audio 4000 RTP/AVP 0\r\n";
        assert_eq!(media(body), Some((String::new(), 4000, 4001)));
    }
    #[test]
    fn sdp_media_skips_disabled_streams_and_prefers_media_level_c() {
        let body = b"v=0\r\nc=IN IP4 10.0.0.1\r\nm=video 0 RTP/AVP 96\r\nm=audio 5000 RTP/AVP 0\r\nc=IN IP4 10.0.0.2\r\nm=audio 6000 RTP/AVP 0\r\n";
        assert_eq!(media(body), Some(("10.0.0.2".into(), 5000, 5001)));
        assert_eq!(
            media(b"v=0\r\nc=IN IP4 10.0.0.5\r\nm=audio 0 RTP/AVP 0\r\n"),
            None
        );
    }
    #[test]
    fn sdp_rewrite_masks_rtcp_and_disables_extra_streams() {
        let mut body = b"v=0\r\no=a 1 2 IN IP4 10.0.0.10\r\nc=IN IP4 10.0.0.10\r\nm=audio 4000 RTP/AVP 0\r\na=rtcp:4001 IN IP4 10.0.0.10\r\nm=video 4002 RTP/AVP 96\r\na=rtcp:4003\r\n".to_vec();
        rewrite_sdp(&mut body, "203.0.113.7".parse().unwrap(), Some(7070));
        let text = String::from_utf8(body).unwrap();
        assert!(text.contains("m=audio 7070 RTP/AVP 0\r\na=rtcp:7071 IN IP4 203.0.113.7\r\n"));
        assert!(text.contains("m=video 0 RTP/AVP 96\r\na=rtcp:0 IN IP4 203.0.113.7\r\n"));
        assert!(!text.contains("10.0.0.10"));
    }
    #[test]
    fn sdp_o_line_with_unexpected_field_count_still_masks_ip() {
        let mut body =
            b"v=0\r\no=user name 123 46 IN IP4 10.0.0.10\r\ns=-\r\nc=IN IP4 10.0.0.10\r\n".to_vec();
        rewrite_sdp(&mut body, "203.0.113.7".parse().unwrap(), None);
        let text = String::from_utf8(body).unwrap();
        assert!(!text.contains("10.0.0.10"), "{text}");
        assert!(
            text.contains("o=user name 123 46 IN IP4 203.0.113.7\r\n"),
            "{text}"
        );

        let mut short = b"v=0\r\no=10.0.0.10\r\ns=-\r\n".to_vec();
        rewrite_sdp(&mut short, "203.0.113.7".parse().unwrap(), None);
        let text = String::from_utf8(short).unwrap();
        assert!(!text.contains("10.0.0.10"), "{text}");
        assert!(text.contains("o=- 0 0 IN IP4 203.0.113.7\r\n"), "{text}");
    }
}
