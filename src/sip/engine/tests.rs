//! In-process end-to-end tests: a real engine on loopback sockets with a fake
//! SBC (the trunk's far end) and fake devices.

use super::*;
use crate::sip::{
    digest::{Challenge, Credentials},
    message::SipMessage,
    sdp,
    util::{response, tag_of},
};

const TRUNK_USER: &str = "+15550100100";
const TRUNK_PW: &str = "trunk-pw";
const DOMAIN: &str = "ims.example.net";

struct Harness {
    public_addr: SocketAddr,
    private_addr: SocketAddr,
    sbc: UdpSocket,
    ctrl: mpsc::UnboundedSender<Control>,
}

struct Device {
    name: &'static str,
    sock: UdpSocket,
}

impl Device {
    fn addr(&self) -> SocketAddr {
        self.sock.local_addr().unwrap()
    }
}

impl Harness {
    async fn inspect<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Engine) -> R + Send + 'static,
    ) -> R {
        let (tx, rx) = oneshot::channel();
        let _ = self.ctrl.send(Control::Inspect(Box::new(move |e| {
            let _ = tx.send(f(e));
        })));
        rx.await.expect("engine alive")
    }

    async fn trunk_ready(&self) -> bool {
        self.inspect(|e| e.trunk_ready(Instant::now())).await
    }

    async fn in_call(&self) -> bool {
        self.inspect(|e| e.call.is_some()).await
    }

    async fn device(&self, name: &'static str) -> Device {
        Device {
            name,
            sock: UdpSocket::bind("127.0.0.3:0").await.unwrap(),
        }
    }
}

fn temp_state(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("sippr-b2bua-{}-{name}.json", std::process::id()))
}

async fn harness(name: &str) -> Harness {
    harness_with(name, "").await
}

/// A harness with extra TOML appended to the config (e.g. `[interfaces]`).
async fn harness_with(name: &str, extra: &str) -> Harness {
    build_harness(name, extra, false).await
}

/// Both sides on one socket, as with a single interface. The fake SBC is on
/// 127.0.0.1, the devices on 127.0.0.3: `private_allowed_cidrs` tells them
/// apart.
async fn single_interface_harness(name: &str) -> Harness {
    build_harness(
        name,
        "[interfaces]\nprivate_allowed_cidrs = [\"127.0.0.3/32\"]",
        true,
    )
    .await
}

async fn build_harness(name: &str, extra: &str, single: bool) -> Harness {
    let path = temp_state(name);
    let _ = std::fs::remove_file(&path);
    let sbc = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let public_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let public_addr = public_sock.local_addr().unwrap();
    // A distinct loopback IP per side: the relay binds the same pooled port
    // on both interface addresses.
    let (private_sock, private_addr) = if single {
        (public_sock.clone(), public_addr)
    } else {
        let s = Arc::new(UdpSocket::bind("127.0.0.2:0").await.unwrap());
        let a = s.local_addr().unwrap();
        (s, a)
    };
    static NEXT_POOL: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
    let base = 20000 + NEXT_POOL.fetch_add(1, std::sync::atomic::Ordering::Relaxed) * 20;
    let text = format!(
        r#"
        [sip.listen.public]
        interface = "lo"
        [sip.listen.private]
        interface = "lo"
        port = {private_port}
        [rtp]
        port_range = [{base}, {}]
        [trunk]
        proxy = "{}"
        domain = "{DOMAIN}"
        username = "{TRUNK_USER}"
        password = "{TRUNK_PW}"
        expires = 1800
        user_agent = "TestUA"
        [[devices]]
        username = "phone1"
        password = "pw-g"
        [[devices]]
        username = "kitchen"
        password = "pw-k"
        {extra}
        "#,
        base + 9,
        sbc.local_addr().unwrap(),
        // The engine gets its sockets from the harness; the config only
        // says whether the two sides are one interface.
        private_port = if single { 5060 } else { 5061 },
    );
    let config: Config = toml::from_str(&text).unwrap();
    config.validate().unwrap();
    let engine = Engine::new(
        config,
        State::load(&path).unwrap(),
        Endpoint {
            side: Side::Public,
            socket: public_sock,
            addr: public_addr,
        },
        Endpoint {
            side: Side::Private,
            socket: private_sock,
            addr: private_addr,
        },
        false,
    );
    let ctrl = engine.control();
    tokio::spawn(engine.run());
    Harness {
        public_addr,
        private_addr,
        sbc,
        ctrl,
    }
}

// ── wire helpers ──────────────────────────────────────────────────────────

async fn recv_from(sock: &UdpSocket) -> (SipMessage, SocketAddr) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (n, src) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .expect("datagram within timeout")
            .unwrap();
        // Skip media sharing a socket.
        if let Ok(m) = SipMessage::parse(&buf[..n]) {
            return (m, src);
        }
    }
}

/// The next request on `sock`, skipping responses.
async fn recv_req(sock: &UdpSocket) -> (Request, SocketAddr) {
    loop {
        if let (SipMessage::Request(r), src) = recv_from(sock).await {
            return (r, src);
        }
    }
}

/// The next response on `sock`, skipping `100 Trying` and requests.
async fn recv_resp(sock: &UdpSocket) -> Response {
    loop {
        if let (SipMessage::Response(r), _) = recv_from(sock).await {
            if r.status_code != 100 {
                return r;
            }
        }
    }
}

/// The next request of `method`, skipping everything else.
async fn expect_req(sock: &UdpSocket, method: Method) -> (Request, SocketAddr) {
    loop {
        let (r, src) = recv_req(sock).await;
        if r.method == method {
            return (r, src);
        }
    }
}

/// Assert no SIP request (other than `skip`) reaches `sock` for 300 ms.
async fn assert_no_request(sock: &UdpSocket, what: &str) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
    while let Ok(r) = tokio::time::timeout_at(deadline, sock.recv(&mut buf)).await {
        let n = r.unwrap();
        if let Ok(SipMessage::Request(req)) = SipMessage::parse(&buf[..n]) {
            panic!("{what}: unexpected {}", req.method);
        }
    }
}

fn sdp(ip: &str, port: u16) -> Vec<u8> {
    format!("v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio {port} RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\n")
        .into_bytes()
}

fn with_sdp(mut m: Response, body: Vec<u8>) -> Response {
    util::set_sdp(&mut m.headers, &mut m.body, body);
    m
}

fn reply(req: &Request, status: u16, tag: &str, contact: Option<SocketAddr>) -> Response {
    let mut r = response(req, status, (status > 100).then_some(tag));
    if let Some(c) = contact {
        r.headers.push("Contact", format!("<sip:x@{c}>"));
    }
    r
}

async fn send(sock: &UdpSocket, bytes: Vec<u8>, to: SocketAddr) {
    sock.send_to(&bytes, to).await.unwrap();
}

fn sdp_media(body: &[u8]) -> (String, u16) {
    let m = sdp::sdp_media(body).expect("SDP with media");
    (m.conn.unwrap().to_string(), m.rtp)
}

// ── trunk / device registration ──────────────────────────────────────────

/// Play the SBC through the trunk's registration: challenge, check the
/// credentials, accept.
async fn register_trunk(h: &Harness) {
    let (r1, src) = expect_req(&h.sbc, Method::Register).await;
    assert!(r1.headers.get("authorization").is_none());
    let mut ch = reply(&r1, 401, "reg", None);
    ch.headers.push(
        "WWW-Authenticate",
        format!(r#"Digest realm="{DOMAIN}",nonce="n0nce==",algorithm=MD5,qop="auth""#),
    );
    send(&h.sbc, ch.to_bytes(), src).await;
    let (r2, src) = expect_req(&h.sbc, Method::Register).await;
    let creds = Credentials::parse(r2.headers.get("authorization").unwrap()).unwrap();
    assert_eq!(creds.username, TRUNK_USER);
    assert!(
        creds.verify("REGISTER", TRUNK_PW),
        "trunk digest must verify"
    );
    let mut ok = reply(&r2, 200, "reg", None);
    ok.headers.push(
        "Contact",
        format!("<sip:{TRUNK_USER}@{}>;expires=1800", h.public_addr),
    );
    send(&h.sbc, ok.to_bytes(), src).await;
    for _ in 0..100 {
        if h.trunk_ready().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("trunk not registered");
}

fn device_register(d: &Device, h: &Harness, auth: Option<String>, branch: &str) -> Vec<u8> {
    let auth = auth.map_or(String::new(), |a| format!("Authorization: {a}\r\n"));
    format!(
        "REGISTER sip:{ip} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {me};branch={branch};rport\r\n\
         From: <sip:{n}@{ip}>;tag=r{n}\r\n\
         To: <sip:{n}@{ip}>\r\n\
         Call-ID: reg-{n}\r\n\
         CSeq: 1 REGISTER\r\n\
         Contact: <sip:{n}@{me}>\r\n\
         Expires: 600\r\n{auth}\
         Content-Length: 0\r\n\r\n",
        ip = h.private_addr.ip(),
        me = d.addr(),
        n = d.name,
    )
    .into_bytes()
}

/// Register `d` with `password`; the final status.
async fn try_register_device(h: &Harness, d: &Device, user: &str, password: &str) -> u16 {
    // Each attempt is a new transaction (fresh branches), as on a real phone.
    let b = util::random_u64();
    send(
        &d.sock,
        device_register(d, h, None, &format!("z9hG4bK-{b}a")),
        h.private_addr,
    )
    .await;
    let ch = recv_resp(&d.sock).await;
    assert_eq!(ch.status_code, 401);
    let ch = Challenge::parse(ch.headers.get("www-authenticate").unwrap()).unwrap();
    let uri = format!("sip:{}", h.private_addr.ip());
    let auth = ch.answer("REGISTER", &uri, user, password, 1);
    send(
        &d.sock,
        device_register(d, h, Some(auth), &format!("z9hG4bK-{b}b")),
        h.private_addr,
    )
    .await;
    recv_resp(&d.sock).await.status_code
}

async fn register_device(h: &Harness, d: &Device) {
    let pw = if d.name == "phone1" { "pw-g" } else { "pw-k" };
    assert_eq!(try_register_device(h, d, d.name, pw).await, 200);
}

#[tokio::test]
async fn trunk_registers_with_digest_and_refreshes_at_80_percent() -> Result<()> {
    let h = harness("trunk-reg").await;
    register_trunk(&h).await;
    let (pinned, next) = h
        .inspect(|e| (e.trunk.registered.map(|(a, _)| a), e.trunk.next_attempt()))
        .await;
    assert_eq!(pinned, Some(h.sbc.local_addr()?));
    let next = next.expect("refresh scheduled");
    let wait = next.saturating_duration_since(Instant::now()).as_secs();
    assert!((1430..=1440).contains(&wait), "refresh in {wait} s");
    Ok(())
}

#[tokio::test]
async fn trunk_failure_backs_off() -> Result<()> {
    let h = harness("trunk-fail").await;
    let (r, src) = expect_req(&h.sbc, Method::Register).await;
    send(&h.sbc, reply(&r, 403, "x", None).to_bytes(), src).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let next = h.inspect(|e| e.trunk.next_attempt()).await.unwrap();
    let wait = next.saturating_duration_since(Instant::now()).as_secs();
    assert!((28..=30).contains(&wait), "retry in {wait} s");
    assert!(!h.trunk_ready().await);
    Ok(())
}

#[tokio::test]
async fn devices_authenticate_with_their_own_credentials() -> Result<()> {
    let h = harness("dev-auth").await;
    let g = h.device("phone1").await;
    assert_eq!(try_register_device(&h, &g, "phone1", "wrong").await, 403);
    assert_eq!(try_register_device(&h, &g, "nobody", "pw-g").await, 403);
    assert_eq!(try_register_device(&h, &g, "kitchen", "pw-g").await, 403);
    assert_eq!(try_register_device(&h, &g, "phone1", "pw-g").await, 200);
    let reg = h
        .inspect(|e| e.state.get("phone1").cloned())
        .await
        .expect("stored");
    assert_eq!(reg.contact_observed, g.addr().to_string());
    assert_eq!(reg.expires, 600);
    Ok(())
}

// ── outgoing ─────────────────────────────────────────────────────────────

fn device_invite(d: &Device, h: &Harness, number: &str, branch: &str) -> Vec<u8> {
    let body = sdp(&d.addr().ip().to_string(), 4000);
    format!(
        "INVITE sip:{number}@{ip};user=phone SIP/2.0\r\n\
         Via: SIP/2.0/UDP {me};branch={branch};rport\r\n\
         From: <sip:{n}@{ip}>;tag=dev{n}\r\n\
         To: <sip:{number}@{ip};user=phone>\r\n\
         Call-ID: out-{n}-{branch}\r\n\
         CSeq: 2 INVITE\r\n\
         Contact: <sip:{n}@{me}>\r\n\
         Content-Type: application/sdp\r\n\
         Content-Length: {}\r\n\r\n",
        body.len(),
        ip = h.private_addr.ip(),
        me = d.addr(),
        n = d.name,
    )
    .into_bytes()
    .into_iter()
    .chain(body)
    .collect()
}

/// An in-dialog request from a device, mirroring the dialog of `resp`.
fn device_in_dialog(d: &Device, method: &str, inv: &Request, resp: &Response, n: u32) -> Vec<u8> {
    let target = util::contact_uri(&resp.headers).unwrap();
    format!(
        "{method} {target} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {me};branch=z9hG4bK-{method}{n};rport\r\n\
         From: {from}\r\n\
         To: {to}\r\n\
         Call-ID: {cid}\r\n\
         CSeq: {n} {method}\r\n\
         Content-Length: 0\r\n\r\n",
        me = d.addr(),
        from = inv.headers.get("from").unwrap(),
        to = resp.headers.get("to").unwrap(),
        cid = inv.headers.get("call-id").unwrap(),
    )
    .into_bytes()
}

/// The full outgoing flow modelled on the field logs: 407 challenge, 183
/// early media, 200, RTP both ways, BYE from the device.
#[tokio::test]
async fn outgoing_call_through_the_trunk() -> Result<()> {
    let h = harness("outgoing").await;
    register_trunk(&h).await;
    let g = h.device("phone1").await;
    register_device(&h, &g).await;

    let dev_inv_bytes = device_invite(&g, &h, "0015550100200", "z9hG4bK-o1");
    let SipMessage::Request(dev_inv) = SipMessage::parse(&dev_inv_bytes)? else {
        unreachable!()
    };
    send(&g.sock, dev_inv_bytes, h.private_addr).await;
    let (SipMessage::Response(trying), _) = recv_from(&g.sock).await else {
        panic!("100 expected");
    };
    assert_eq!(trying.status_code, 100);

    // The trunk INVITE carries sippr's identity, not the device's.
    let (inv1, src) = expect_req(&h.sbc, Method::Invite).await;
    assert_eq!(inv1.uri, format!("sip:0015550100200@{DOMAIN};user=phone"));
    assert!(inv1
        .headers
        .get("from")
        .unwrap()
        .contains(&format!("sip:{TRUNK_USER}@{DOMAIN}")));
    assert!(!inv1.headers.get("call-id").unwrap().contains("out-phone1"));
    assert_eq!(inv1.headers.get("user-agent"), Some("TestUA"));
    let (ip, relay_port) = sdp_media(&inv1.body);
    assert_eq!(ip, h.public_addr.ip().to_string());

    // 407: sippr ACKs and re-INVITEs with credentials.
    let mut ch = reply(&inv1, 407, "c1", None);
    ch.headers.push(
        "Proxy-Authenticate",
        format!(r#"Digest realm="{DOMAIN}",nonce="inv-n",algorithm=MD5,qop="auth""#),
    );
    send(&h.sbc, ch.to_bytes(), src).await;
    let (ack, _) = expect_req(&h.sbc, Method::Ack).await;
    assert_eq!(top_via_branch(&ack.headers), top_via_branch(&inv1.headers));
    let (inv2, src) = expect_req(&h.sbc, Method::Invite).await;
    let creds = Credentials::parse(inv2.headers.get("proxy-authorization").unwrap()).unwrap();
    assert!(creds.verify("INVITE", TRUNK_PW));
    assert_eq!(
        cseq(&inv2.headers).unwrap().0,
        cseq(&inv1.headers).unwrap().0 + 1
    );
    assert_eq!(inv2.headers.get("call-id"), inv1.headers.get("call-id"));

    // 183 with early media reaches the device pointing at the relay.
    let sbc_media = UdpSocket::bind("127.0.0.1:0").await?;
    let sbc_sdp = sdp("127.0.0.1", sbc_media.local_addr()?.port());
    let contact = Some(h.sbc.local_addr()?);
    send(
        &h.sbc,
        with_sdp(reply(&inv2, 183, "far", contact), sbc_sdp.clone()).to_bytes(),
        src,
    )
    .await;
    let r183 = recv_resp(&g.sock).await;
    assert_eq!(r183.status_code, 183);
    let (ip, port) = sdp_media(&r183.body);
    assert_eq!((ip, port), (h.private_addr.ip().to_string(), relay_port));

    // 200: sippr ACKs the SBC; the device gets 200 and ACKs sippr.
    send(
        &h.sbc,
        with_sdp(reply(&inv2, 200, "far", contact), sbc_sdp).to_bytes(),
        src,
    )
    .await;
    let (ack, _) = expect_req(&h.sbc, Method::Ack).await;
    assert!(ack.headers.get("to").unwrap().contains("tag=far"));
    assert!(ack.headers.get("proxy-authorization").is_some());
    let ok = recv_resp(&g.sock).await;
    assert_eq!(ok.status_code, 200);
    send(
        &g.sock,
        device_in_dialog(&g, "ACK", &dev_inv, &ok, 2),
        h.private_addr,
    )
    .await;

    // RTP both ways through the relay.
    let dev_media = UdpSocket::bind(SocketAddr::new(g.addr().ip(), 4000)).await?;
    dev_media
        .send_to(
            b"\x80\x08from-device",
            SocketAddr::new(h.private_addr.ip(), relay_port),
        )
        .await?;
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), sbc_media.recv(&mut buf)).await??;
    assert_eq!(&buf[..n], b"\x80\x08from-device");
    sbc_media
        .send_to(
            b"\x80\x08from-sbc",
            SocketAddr::new(h.public_addr.ip(), relay_port),
        )
        .await?;
    let n = tokio::time::timeout(Duration::from_secs(2), dev_media.recv(&mut buf)).await??;
    assert_eq!(&buf[..n], b"\x80\x08from-sbc");

    // The device hangs up: sippr answers it and BYEs the SBC with credentials.
    send(
        &g.sock,
        device_in_dialog(&g, "BYE", &dev_inv, &ok, 3),
        h.private_addr,
    )
    .await;
    assert_eq!(recv_resp(&g.sock).await.status_code, 200);
    let (bye, src) = expect_req(&h.sbc, Method::Bye).await;
    assert_eq!(bye.uri, format!("sip:x@{}", h.sbc.local_addr()?));
    assert!(bye.headers.get("proxy-authorization").is_some());
    send(&h.sbc, reply(&bye, 200, "far", None).to_bytes(), src).await;
    assert!(!h.in_call().await);
    Ok(())
}

#[tokio::test]
async fn second_outgoing_call_gets_busy() -> Result<()> {
    let h = harness("busy-out").await;
    register_trunk(&h).await;
    let (g, k) = (h.device("phone1").await, h.device("kitchen").await);
    register_device(&h, &g).await;
    register_device(&h, &k).await;
    send(
        &g.sock,
        device_invite(&g, &h, "0501", "z9hG4bK-b1"),
        h.private_addr,
    )
    .await;
    expect_req(&h.sbc, Method::Invite).await;
    send(
        &k.sock,
        device_invite(&k, &h, "0502", "z9hG4bK-b2"),
        h.private_addr,
    )
    .await;
    assert_eq!(recv_resp(&k.sock).await.status_code, 486);
    assert_no_request(&h.sbc, "no second trunk INVITE").await;
    Ok(())
}

#[tokio::test]
async fn outgoing_needs_registration_on_both_sides() -> Result<()> {
    let h = harness("unreg").await;
    let g = h.device("phone1").await;
    // Unregistered device: refused.
    send(
        &g.sock,
        device_invite(&g, &h, "0501", "z9hG4bK-u1"),
        h.private_addr,
    )
    .await;
    assert_eq!(recv_resp(&g.sock).await.status_code, 403);
    // Registered device, trunk not registered yet: 503.
    register_device(&h, &g).await;
    send(
        &g.sock,
        device_invite(&g, &h, "0501", "z9hG4bK-u2"),
        h.private_addr,
    )
    .await;
    assert_eq!(recv_resp(&g.sock).await.status_code, 503);
    Ok(())
}

#[tokio::test]
async fn device_cancel_cancels_the_trunk_invite() -> Result<()> {
    let h = harness("cancel-out").await;
    register_trunk(&h).await;
    let g = h.device("phone1").await;
    register_device(&h, &g).await;
    let inv_bytes = device_invite(&g, &h, "0501", "z9hG4bK-c1");
    send(&g.sock, inv_bytes.clone(), h.private_addr).await;
    let (inv, src) = expect_req(&h.sbc, Method::Invite).await;
    send(&h.sbc, reply(&inv, 180, "far", Some(src)).to_bytes(), src).await;
    assert_eq!(recv_resp(&g.sock).await.status_code, 180);

    let SipMessage::Request(dev_inv) = SipMessage::parse(&inv_bytes)? else {
        unreachable!()
    };
    let mut cancel = util::build_cancel(&dev_inv);
    cancel.headers.insert_top("X-Test", "1");
    send(&g.sock, cancel.to_bytes(), h.private_addr).await;
    // The device gets 200 for the CANCEL and 487 for its INVITE.
    let mut got = vec![
        recv_resp(&g.sock).await.status_code,
        recv_resp(&g.sock).await.status_code,
    ];
    got.sort();
    assert_eq!(got, [200, 487]);
    let (c, src) = expect_req(&h.sbc, Method::Cancel).await;
    assert_eq!(top_via_branch(&c.headers), top_via_branch(&inv.headers));
    send(&h.sbc, reply(&c, 200, "far", None).to_bytes(), src).await;
    send(&h.sbc, reply(&inv, 487, "far", None).to_bytes(), src).await;
    expect_req(&h.sbc, Method::Ack).await;
    assert!(!h.in_call().await);
    Ok(())
}

// ── incoming ─────────────────────────────────────────────────────────────

fn sbc_invite(h: &Harness, branch: &str, cid: &str) -> Vec<u8> {
    let body = sdp("127.0.0.1", 30000);
    format!(
        "INVITE sip:{TRUNK_USER}@{pub_addr} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {sbc};branch={branch};xr=1\r\n\
         From: <tel:05550100200;noa=national>;tag=sbcfrom\r\n\
         To: <sip:05550100100@{sbc_ip};user=phone>\r\n\
         Call-ID: {cid}\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:{sbc};xp=1>\r\n\
         Content-Type: application/sdp\r\n\
         Content-Length: {}\r\n\r\n",
        body.len(),
        pub_addr = h.public_addr,
        sbc = h.sbc.local_addr().unwrap(),
        sbc_ip = h.sbc.local_addr().unwrap().ip(),
    )
    .into_bytes()
    .into_iter()
    .chain(body)
    .collect()
}

/// Incoming call: every device rings, the first to answer wins and the
/// other is cancelled; the far end hangs up.
#[tokio::test]
async fn incoming_rings_all_devices_first_answer_wins() -> Result<()> {
    let h = harness("incoming").await;
    register_trunk(&h).await;
    let (g, k) = (h.device("phone1").await, h.device("kitchen").await);
    register_device(&h, &g).await;
    register_device(&h, &k).await;

    let sbc_inv = sbc_invite(&h, "z9hG4bK-in1", "in-1@sbc");
    let SipMessage::Request(sbc_req) = SipMessage::parse(&sbc_inv)? else {
        unreachable!()
    };
    send(&h.sbc, sbc_inv, h.public_addr).await;
    let (SipMessage::Response(trying), _) = recv_from(&h.sbc).await else {
        panic!("100 expected");
    };
    assert_eq!(trying.status_code, 100);

    let (gi, gsrc) = expect_req(&g.sock, Method::Invite).await;
    let (ki, ksrc) = expect_req(&k.sock, Method::Invite).await;
    for i in [&gi, &ki] {
        assert!(
            i.headers.get("from").unwrap().contains("05550100200"),
            "caller ID"
        );
        let (ip, _) = sdp_media(&i.body);
        assert_eq!(ip, h.private_addr.ip().to_string());
    }
    assert_eq!(gi.uri, format!("sip:phone1@{}", g.addr()));

    // The kitchen rings: the SBC hears 180.
    send(
        &k.sock,
        reply(&ki, 180, "k", Some(k.addr())).to_bytes(),
        ksrc,
    )
    .await;
    assert_eq!(recv_resp(&h.sbc).await.status_code, 180);

    // The DECT phone answers first.
    let g_sdp = sdp(&g.addr().ip().to_string(), 4100);
    send(
        &g.sock,
        with_sdp(reply(&gi, 200, "g", Some(g.addr())), g_sdp).to_bytes(),
        gsrc,
    )
    .await;
    expect_req(&g.sock, Method::Ack).await;
    let ok = recv_resp(&h.sbc).await;
    assert_eq!(ok.status_code, 200);
    let (ip, _) = sdp_media(&ok.body);
    assert_eq!(ip, h.public_addr.ip().to_string());
    assert!(ok.headers.get("contact").unwrap().contains(TRUNK_USER));

    // The kitchen is cancelled.
    let (kc, ksrc) = expect_req(&k.sock, Method::Cancel).await;
    assert_eq!(top_via_branch(&kc.headers), top_via_branch(&ki.headers));
    send(&k.sock, reply(&kc, 200, "k", None).to_bytes(), ksrc).await;
    send(&k.sock, reply(&ki, 487, "k", None).to_bytes(), ksrc).await;
    expect_req(&k.sock, Method::Ack).await;

    // The SBC ACKs, then hangs up; the DECT phone gets the BYE.
    let to = ok.headers.get("to").unwrap();
    let sbc_in_dialog = |method: &str, n: u32| {
        format!(
            "{method} sip:{TRUNK_USER}@{} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {};branch=z9hG4bK-{method}{n}\r\n\
             From: {}\r\nTo: {to}\r\nCall-ID: in-1@sbc\r\nCSeq: {n} {method}\r\n\
             Content-Length: 0\r\n\r\n",
            h.public_addr,
            h.sbc.local_addr().unwrap(),
            sbc_req.headers.get("from").unwrap(),
        )
        .into_bytes()
    };
    send(&h.sbc, sbc_in_dialog("ACK", 1), h.public_addr).await;
    send(&h.sbc, sbc_in_dialog("BYE", 2), h.public_addr).await;
    assert_eq!(recv_resp(&h.sbc).await.status_code, 200);
    let (bye, gsrc) = expect_req(&g.sock, Method::Bye).await;
    assert!(bye.headers.get("to").unwrap().contains("tag=g"));
    send(&g.sock, reply(&bye, 200, "g", None).to_bytes(), gsrc).await;
    assert!(!h.in_call().await);
    assert_no_request(&k.sock, "the kitchen is not involved").await;
    Ok(())
}

#[tokio::test]
async fn incoming_while_busy_gets_486() -> Result<()> {
    let h = harness("busy-in").await;
    register_trunk(&h).await;
    let g = h.device("phone1").await;
    register_device(&h, &g).await;
    send(
        &h.sbc,
        sbc_invite(&h, "z9hG4bK-a", "in-a@sbc"),
        h.public_addr,
    )
    .await;
    expect_req(&g.sock, Method::Invite).await;
    send(
        &h.sbc,
        sbc_invite(&h, "z9hG4bK-b", "in-b@sbc"),
        h.public_addr,
    )
    .await;
    let r = recv_resp(&h.sbc).await;
    assert_eq!(r.status_code, 486);
    assert_eq!(r.headers.get("call-id"), Some("in-b@sbc"));
    Ok(())
}

#[tokio::test]
async fn incoming_all_devices_reject() -> Result<()> {
    let h = harness("reject").await;
    register_trunk(&h).await;
    let (g, k) = (h.device("phone1").await, h.device("kitchen").await);
    register_device(&h, &g).await;
    register_device(&h, &k).await;
    send(
        &h.sbc,
        sbc_invite(&h, "z9hG4bK-r", "in-r@sbc"),
        h.public_addr,
    )
    .await;
    let (gi, gsrc) = expect_req(&g.sock, Method::Invite).await;
    let (ki, ksrc) = expect_req(&k.sock, Method::Invite).await;
    send(&g.sock, reply(&gi, 486, "g", None).to_bytes(), gsrc).await;
    assert_no_request(&h.sbc, "no final while the kitchen still rings").await;
    send(&k.sock, reply(&ki, 603, "k", None).to_bytes(), ksrc).await;
    assert_eq!(recv_resp(&h.sbc).await.status_code, 486);
    assert!(!h.in_call().await);
    Ok(())
}

#[tokio::test]
async fn incoming_without_devices_gets_480() -> Result<()> {
    let h = harness("nodev").await;
    register_trunk(&h).await;
    send(
        &h.sbc,
        sbc_invite(&h, "z9hG4bK-n", "in-n@sbc"),
        h.public_addr,
    )
    .await;
    assert_eq!(recv_resp(&h.sbc).await.status_code, 480);
    Ok(())
}

#[tokio::test]
async fn caller_cancel_stops_every_device() -> Result<()> {
    let h = harness("cancel-in").await;
    register_trunk(&h).await;
    let (g, k) = (h.device("phone1").await, h.device("kitchen").await);
    register_device(&h, &g).await;
    register_device(&h, &k).await;
    let inv = sbc_invite(&h, "z9hG4bK-x", "in-x@sbc");
    let SipMessage::Request(sbc_req) = SipMessage::parse(&inv)? else {
        unreachable!()
    };
    send(&h.sbc, inv, h.public_addr).await;
    let (gi, gsrc) = expect_req(&g.sock, Method::Invite).await;
    let (ki, ksrc) = expect_req(&k.sock, Method::Invite).await;
    send(
        &g.sock,
        reply(&gi, 180, "g", Some(g.addr())).to_bytes(),
        gsrc,
    )
    .await;
    send(
        &k.sock,
        reply(&ki, 180, "k", Some(k.addr())).to_bytes(),
        ksrc,
    )
    .await;
    assert_eq!(recv_resp(&h.sbc).await.status_code, 180);

    send(
        &h.sbc,
        util::build_cancel(&sbc_req).to_bytes(),
        h.public_addr,
    )
    .await;
    let mut got = vec![
        recv_resp(&h.sbc).await.status_code,
        recv_resp(&h.sbc).await.status_code,
    ];
    got.sort();
    assert_eq!(got, [200, 487]);
    for (d, inv) in [(&g, &gi), (&k, &ki)] {
        let (c, _) = expect_req(&d.sock, Method::Cancel).await;
        assert_eq!(top_via_branch(&c.headers), top_via_branch(&inv.headers));
    }
    let _ = (gsrc, ksrc);
    assert!(!h.in_call().await);
    Ok(())
}

#[tokio::test]
async fn sbc_session_refresh_is_answered_locally() -> Result<()> {
    let h = harness("refresh").await;
    register_trunk(&h).await;
    let g = h.device("phone1").await;
    register_device(&h, &g).await;
    send(
        &h.sbc,
        sbc_invite(&h, "z9hG4bK-s", "in-s@sbc"),
        h.public_addr,
    )
    .await;
    let (gi, gsrc) = expect_req(&g.sock, Method::Invite).await;
    let g_sdp = sdp(&g.addr().ip().to_string(), 4200);
    send(
        &g.sock,
        with_sdp(reply(&gi, 200, "g", Some(g.addr())), g_sdp).to_bytes(),
        gsrc,
    )
    .await;
    expect_req(&g.sock, Method::Ack).await;
    let ok = recv_resp(&h.sbc).await;
    let answer = ok.body.clone();
    // A session-timer re-INVITE from the SBC gets the same SDP back.
    let reinv = format!(
        "INVITE sip:{TRUNK_USER}@{} SIP/2.0\r\nVia: SIP/2.0/UDP {};branch=z9hG4bK-re\r\n\
         From: <tel:05550100200;noa=national>;tag=sbcfrom\r\nTo: {}\r\nCall-ID: in-s@sbc\r\n\
         CSeq: 5 INVITE\r\nContent-Length: 0\r\n\r\n",
        h.public_addr,
        h.sbc.local_addr()?,
        ok.headers.get("to").unwrap()
    );
    send(&h.sbc, reinv.into_bytes(), h.public_addr).await;
    let r = recv_resp(&h.sbc).await;
    assert_eq!(r.status_code, 200);
    assert_eq!(r.body, answer);
    assert_eq!(
        tag_of(r.headers.get("to").unwrap()),
        tag_of(ok.headers.get("to").unwrap())
    );
    assert_no_request(&g.sock, "the device is not bothered").await;
    Ok(())
}

/// Both devices answer at once: the second, whose CANCEL crosses its 200,
/// is ACKed and hung up; the SBC sees a single 200.
#[tokio::test]
async fn late_second_answer_is_hung_up() -> Result<()> {
    let h = harness("late-answer").await;
    register_trunk(&h).await;
    let (g, k) = (h.device("phone1").await, h.device("kitchen").await);
    register_device(&h, &g).await;
    register_device(&h, &k).await;
    send(
        &h.sbc,
        sbc_invite(&h, "z9hG4bK-l", "in-l@sbc"),
        h.public_addr,
    )
    .await;
    let (gi, gsrc) = expect_req(&g.sock, Method::Invite).await;
    let (ki, ksrc) = expect_req(&k.sock, Method::Invite).await;
    let g_sdp = sdp(&g.addr().ip().to_string(), 4300);
    let k_sdp = sdp(&k.addr().ip().to_string(), 4302);
    send(
        &g.sock,
        with_sdp(reply(&gi, 200, "g", Some(g.addr())), g_sdp).to_bytes(),
        gsrc,
    )
    .await;
    expect_req(&g.sock, Method::Ack).await;
    assert_eq!(recv_resp(&h.sbc).await.status_code, 200);
    send(
        &k.sock,
        with_sdp(reply(&ki, 200, "k", Some(k.addr())), k_sdp).to_bytes(),
        ksrc,
    )
    .await;
    let (ack, _) = expect_req(&k.sock, Method::Ack).await;
    assert!(ack.headers.get("to").unwrap().contains("tag=k"));
    let (bye, _) = expect_req(&k.sock, Method::Bye).await;
    assert!(bye.headers.get("to").unwrap().contains("tag=k"));
    assert!(h.in_call().await, "the DECT phone's call goes on");
    assert_no_request(&g.sock, "the winner is left alone").await;
    Ok(())
}

/// Field (13 Dec): the provider moved the public address by DHCP
/// (198.51.100.10 → 198.51.100.11). On the reload that follows, the trunk
/// registers afresh from the new socket, with a Contact naming the new
/// address.
#[tokio::test]
async fn public_address_change_re_registers_the_trunk() -> Result<()> {
    let h = harness("addr-move").await;
    register_trunk(&h).await;
    let new_sock = Arc::new(UdpSocket::bind("127.0.0.4:0").await?);
    let new_addr = new_sock.local_addr()?;
    h.inspect(move |e| {
        let public = Endpoint {
            side: Side::Public,
            socket: new_sock,
            addr: new_addr,
        };
        let (config, private) = (e.config.clone(), e.private.clone());
        e.on_control(Control::Reload {
            config: Box::new(config),
            public,
            private,
        });
        assert!(!e.trunk_ready(Instant::now()), "registration starts over");
        // Due now: run the trunk timer so it re-registers.
        e.trunk_timers(Instant::now());
    })
    .await;
    let (reg, src) = expect_req(&h.sbc, Method::Register).await;
    assert_eq!(src, new_addr, "sent from the new socket");
    assert!(reg
        .headers
        .get("contact")
        .unwrap()
        .contains(&new_addr.to_string()));
    assert!(reg
        .headers
        .get("via")
        .unwrap()
        .contains(&new_addr.to_string()));
    Ok(())
}

/// Field (13 Dec): a softphone's RFC 5626 CRLF keepalive was logged as
/// "malformed SIP … empty SIP message". A CRLFCRLF ping now gets a CRLF
/// pong; a single CRLF is silently ignored.
#[tokio::test]
async fn crlf_keepalive_gets_a_pong() -> Result<()> {
    let h = harness("keepalive").await;
    let d = h.device("mobile").await;
    send(&d.sock, b"\r\n\r\n".to_vec(), h.private_addr).await;
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), d.sock.recv(&mut buf)).await??;
    assert_eq!(&buf[..n], b"\r\n");
    send(&d.sock, b"\r\n".to_vec(), h.private_addr).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(300), d.sock.recv(&mut buf))
            .await
            .is_err(),
        "a bare CRLF is not answered"
    );
    Ok(())
}

/// The public CIDR filter is the only guard against anyone on the provider's
/// network ringing the devices: an INVITE from outside the list gets 403 and
/// rings nothing; the SBC's own INVITE still rings.
#[tokio::test]
async fn public_cidr_filter_blocks_foreign_invites() -> Result<()> {
    let sbc_ip = "127.0.0.1";
    let h = harness_with(
        "pub-cidr",
        &format!("[interfaces]\npublic_allowed_cidrs = [\"{sbc_ip}/32\"]"),
    )
    .await;
    register_trunk(&h).await;
    let g = h.device("phone1").await;
    register_device(&h, &g).await;

    let stranger = UdpSocket::bind("127.0.0.5:0").await?;
    send(
        &stranger,
        sbc_invite(&h, "z9hG4bK-x1", "spoof@x"),
        h.public_addr,
    )
    .await;
    assert_eq!(recv_resp(&stranger).await.status_code, 403);
    assert_no_request(&g.sock, "a foreign INVITE must not ring").await;
    assert!(!h.in_call().await);

    send(
        &h.sbc,
        sbc_invite(&h, "z9hG4bK-x2", "real@sbc"),
        h.public_addr,
    )
    .await;
    expect_req(&g.sock, Method::Invite).await;
    Ok(())
}

/// Single interface: one socket serves the SBC and the devices. Devices
/// register and call by source CIDR; the SBC's INVITE rings them; RTP flows
/// both ways through one relay socket.
#[tokio::test]
async fn single_interface_full_call() -> Result<()> {
    let h = single_interface_harness("single").await;
    assert_eq!(h.public_addr, h.private_addr);
    register_trunk(&h).await;
    let g = h.device("phone1").await;
    register_device(&h, &g).await;

    // Incoming: the SBC's INVITE rings the device, which answers.
    send(
        &h.sbc,
        sbc_invite(&h, "z9hG4bK-si", "si@sbc"),
        h.public_addr,
    )
    .await;
    let (gi, gsrc) = expect_req(&g.sock, Method::Invite).await;
    let (ip, relay_port) = sdp_media(&gi.body);
    assert_eq!(ip, h.public_addr.ip().to_string());
    let dev_media = UdpSocket::bind(SocketAddr::new(g.addr().ip(), 0)).await?;
    let g_sdp = sdp(&g.addr().ip().to_string(), dev_media.local_addr()?.port());
    send(
        &g.sock,
        with_sdp(reply(&gi, 200, "g", Some(g.addr())), g_sdp).to_bytes(),
        gsrc,
    )
    .await;
    expect_req(&g.sock, Method::Ack).await;
    let ok = recv_resp(&h.sbc).await;
    assert_eq!(ok.status_code, 200);

    // RTP: the SBC's media (30000 in sbc_invite's SDP) and the device's,
    // through the one relay socket.
    let sbc_media = UdpSocket::bind("127.0.0.1:30000").await?;
    let relay = SocketAddr::new(h.public_addr.ip(), relay_port);
    dev_media.send_to(b"\x80\x08dev", relay).await?;
    let mut buf = [0u8; 32];
    let n = tokio::time::timeout(Duration::from_secs(2), sbc_media.recv(&mut buf)).await??;
    assert_eq!(&buf[..n], b"\x80\x08dev");
    sbc_media.send_to(b"\x80\x08sbc", relay).await?;
    let n = tokio::time::timeout(Duration::from_secs(2), dev_media.recv(&mut buf)).await??;
    assert_eq!(&buf[..n], b"\x80\x08sbc");
    Ok(())
}

/// Single interface: a REGISTER from outside `private_allowed_cidrs` is the
/// public side, where devices may not register: 403, nothing stored.
#[tokio::test]
async fn single_interface_rejects_public_registrations() -> Result<()> {
    let h = single_interface_harness("single-reg").await;
    let outsider = Device {
        name: "phone1",
        sock: UdpSocket::bind("127.0.0.4:0").await?,
    };
    send(
        &outsider.sock,
        device_register(&outsider, &h, None, "z9hG4bK-o"),
        h.public_addr,
    )
    .await;
    assert_eq!(recv_resp(&outsider.sock).await.status_code, 403);
    assert!(h.inspect(|e| e.state.get("phone1").is_none()).await);
    Ok(())
}

/// Field probe (14 Dec): through a NAT, the SBC's REGISTER reply carries
/// `received=` and `rport=` with the address it saw. sippr advertises that
/// address from then on: it registers again with a Contact naming it, and a
/// call's Via, Contact and SDP use it too.
#[tokio::test]
async fn learns_its_nat_address_from_the_sbc() -> Result<()> {
    let h = harness("nat").await;
    let nat: SocketAddr = "198.51.100.10:5060".parse()?;
    // As the SBC does: fill in the request's bare `;rport` and add `received`.
    let natted = |resp: &mut Response| {
        let via = resp.headers.get_mut("via").unwrap();
        *via = via.replace(
            ";rport",
            &format!(";received={};rport={}", nat.ip(), nat.port()),
        );
    };

    // The first registration's 401 and 200 both report the NAT address.
    let (r1, src) = expect_req(&h.sbc, Method::Register).await;
    assert!(r1
        .headers
        .get("contact")
        .unwrap()
        .contains(&h.public_addr.to_string()));
    let mut ch = reply(&r1, 401, "reg", None);
    ch.headers.push(
        "WWW-Authenticate",
        format!(r#"Digest realm="{DOMAIN}",nonce="n",algorithm=MD5,qop="auth""#),
    );
    natted(&mut ch);
    send(&h.sbc, ch.to_bytes(), src).await;
    let (r2, src) = expect_req(&h.sbc, Method::Register).await;
    assert!(
        r2.headers
            .get("contact")
            .unwrap()
            .contains(&nat.to_string()),
        "the retry already advertises the NAT address"
    );
    // Field (14 Dec): r2's Via already names the NAT address, so the SBC
    // only fills in rport and leaves `received` out.
    let mut ok = reply(&r2, 200, "reg", None);
    ok.headers
        .push("Contact", format!("<sip:{TRUNK_USER}@{nat}>;expires=1800"));
    let via = ok.headers.get_mut("via").unwrap();
    *via = via.replace(";rport", &format!(";rport={}", nat.port()));
    send(&h.sbc, ok.to_bytes(), src).await;
    for _ in 0..100 {
        if h.trunk_ready().await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(h.trunk_ready().await);
    assert_eq!(h.inspect(|e| e.trunk.nat).await, Some(nat));
    assert_no_request(&h.sbc, "no re-REGISTER loop after the 200").await;

    // An outgoing call advertises the NAT address in Via, Contact and SDP.
    let g = h.device("phone1").await;
    register_device(&h, &g).await;
    send(
        &g.sock,
        device_invite(&g, &h, "0501", "z9hG4bK-n1"),
        h.private_addr,
    )
    .await;
    let (inv, _) = expect_req(&h.sbc, Method::Invite).await;
    assert!(inv.headers.get("via").unwrap().contains(&nat.to_string()));
    assert!(inv
        .headers
        .get("contact")
        .unwrap()
        .contains(&nat.to_string()));
    assert_eq!(sdp_media(&inv.body).0, nat.ip().to_string());
    Ok(())
}

/// Without a NAT nothing changes: replies whose `received`/`rport` match our
/// own address keep the interface address advertised.
#[tokio::test]
async fn no_nat_keeps_the_interface_address() -> Result<()> {
    let h = harness("no-nat").await;
    let (r, src) = expect_req(&h.sbc, Method::Register).await;
    let mut ok = reply(&r, 200, "reg", None);
    let via = ok.headers.get_mut("via").unwrap();
    *via = via.replace(
        ";rport",
        &format!(
            ";received={};rport={}",
            h.public_addr.ip(),
            h.public_addr.port()
        ),
    );
    send(&h.sbc, ok.to_bytes(), src).await;
    for _ in 0..100 {
        if h.trunk_ready().await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(h.trunk_ready().await);
    assert_eq!(h.inspect(|e| e.trunk.nat).await, None);
    Ok(())
}

/// Field (14 Dec): behind a NAT the SBC sends "hello" every ~30 s to keep
/// the mapping open; each was logged as malformed SIP. Non-SIP datagrams are
/// keepalives; anything carrying SIP/2.0 is still parsed (and warned about).
#[test]
fn non_sip_datagrams_are_keepalives() {
    assert!(is_keepalive(b"hello"));
    assert!(is_keepalive(b"\r\n\r\n"));
    assert!(is_keepalive(b""));
    assert!(!is_keepalive(b"OPTIONS sip:x SIP/2.0\r\n\r\n"));
    assert!(!is_keepalive(b"SIP/2.0 200 OK"));
}

#[tokio::test]
async fn shutdown_hangs_up_active_call() -> Result<()> {
    let h = harness("shutdown-bye").await;
    register_trunk(&h).await;
    let d = h.device("phone1").await;
    register_device(&h, &d).await;

    send(
        &h.sbc,
        sbc_invite(&h, "z9hG4bK-sd-1", "cid-sd-1"),
        h.public_addr,
    )
    .await;
    let (dev_inv, dev_src) = expect_req(&d.sock, Method::Invite).await;
    send(
        &d.sock,
        with_sdp(
            reply(&dev_inv, 200, "d1", Some(d.addr())),
            sdp("127.0.0.3", 4000),
        )
        .to_bytes(),
        dev_src,
    )
    .await;
    let _ = expect_req(&d.sock, Method::Ack).await;
    assert_eq!(recv_resp(&h.sbc).await.status_code, 200);
    assert!(h.in_call().await);

    let (tx, rx) = oneshot::channel();
    let _ = h.ctrl.send(Control::Shutdown(tx));
    rx.await??;

    let _ = expect_req(&h.sbc, Method::Bye).await;
    let _ = expect_req(&d.sock, Method::Bye).await;
    Ok(())
}

#[tokio::test]
async fn wildcard_contact_requires_zero_expires() -> Result<()> {
    let h = harness("wildcard-reg").await;
    let d = h.device("phone1").await;
    register_device(&h, &d).await;

    let b = util::random_u64();
    send(
        &d.sock,
        device_register(&d, &h, None, &format!("z9hG4bK-{b}a")),
        h.private_addr,
    )
    .await;
    let ch = recv_resp(&d.sock).await;
    let ch = Challenge::parse(ch.headers.get("www-authenticate").unwrap()).unwrap();
    let uri = format!("sip:{}", h.private_addr.ip());
    let auth = ch.answer("REGISTER", &uri, "phone1", "pw-g", 1);
    let bad = format!(
        "REGISTER {uri} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {};branch=z9hG4bK-{b}b;rport\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:phone1@{ip}>;tag=d-{name}\r\n\
         To: <sip:phone1@{ip}>\r\n\
         Call-ID: reg-{name}\r\n\
         CSeq: 2 REGISTER\r\n\
         Contact: *\r\n\
         Expires: 3600\r\n\
         Authorization: {auth}\r\n\r\n",
        d.addr(),
        ip = h.private_addr.ip(),
        name = d.name
    );
    send(&d.sock, bad.into_bytes(), h.private_addr).await;
    assert_eq!(recv_resp(&d.sock).await.status_code, 400);
    assert!(
        h.inspect(|e| e.state.get("phone1").is_some()).await,
        "phone1 must still be registered"
    );
    Ok(())
}

#[tokio::test]
async fn configured_public_ip_switches_on_sbc_mismatch() -> Result<()> {
    let h = harness("cfg-pub-ip").await;
    let configured: std::net::IpAddr = "10.145.77.41".parse().unwrap();
    h.inspect(move |e| e.config.sip.public_ip = Some(configured))
        .await;

    let (r, src) = expect_req(&h.sbc, Method::Register).await;
    let expected = format!("{configured}:{}", h.public_addr.port());
    assert!(r.headers.get("via").unwrap().contains(&expected));
    assert!(r.headers.get("contact").unwrap().contains(&expected));

    // When the SBC reports a different received IP, switch to it and re-register.
    let mut ok = reply(&r, 200, "reg", None);
    let via = ok.headers.get_mut("via").unwrap();
    *via = via.replace(";rport", ";received=198.51.100.99;rport=61234");
    send(&h.sbc, ok.to_bytes(), src).await;

    let (r2, src2) = expect_req(&h.sbc, Method::Register).await;
    assert!(r2.headers.get("via").unwrap().contains("198.51.100.99:61234"));
    assert!(r2
        .headers
        .get("contact")
        .unwrap()
        .contains("198.51.100.99:61234"));

    let mut ok2 = reply(&r2, 200, "reg", None);
    let via2 = ok2.headers.get_mut("via").unwrap();
    *via2 = via2.replace(";rport", ";received=198.51.100.99;rport=61234");
    send(&h.sbc, ok2.to_bytes(), src2).await;
    for _ in 0..100 {
        if h.trunk_ready().await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(h.trunk_ready().await);
    assert_eq!(
        h.inspect(|e| e.advertised(Side::Public)).await,
        "198.51.100.99:61234".parse::<SocketAddr>()?
    );
    Ok(())
}
