# sippr

A **SIP trunk B2BUA for local devices, with a UDP-only RTP relay**, written in
Rust. sippr registers with the provider's SBC as a SIP trunk, using
credentials it holds itself, and is the registrar for one or more local SIP
devices on a private interface. Each call is two separate dialogs, the trunk
leg and a device leg, bridged by sippr, with the RTP audio relayed between
them.

It is a single native binary: **no C dependencies** and **no TCP/TLS** (UDP
only, in both the protocol and the dependencies). It is built for FreeBSD and
runs equally well on Linux.

---

## Features

- **SIP trunk registration.** sippr registers `sip:<username>@<domain>` with
  the SBC and answers its digest challenge.
  - Refreshes at 80 % of the lifetime the registrar grants.
  - Honours `423 (Interval Too Brief)`.
  - On failure it retries with backoff: 30 s, doubling up to 5 min.
  - Unregisters on shutdown.
  - A DNS-named SBC is resolved to all addresses. If REGISTER gets
    no response at all for 4s, it moves on to the next address. Sippr stays
    on whichever address answered.
- **Local registrar.** Each device in `[[devices]]` registers with its own
  user name and password.
  - A registered device is trusted: its calls are recognised by the source
    address it registered from.
  - Registrations persist across restarts in a JSON file.
- **Outgoing calls.** A device's INVITE becomes a new INVITE from the trunk
  identity, so the caller ID is always the trunk number.
  - sippr answers the SBC's `407 (Proxy Authentication Required)` itself.
  - Ringing, early media `183 (Session Progress)`, answer and failures are passed back to
    the device. A CANCEL from the device cancels the trunk INVITE.
  - The trunk carries **one call at a time**: a second device trying to call
    gets `486 (Busy Here)`.
  - With the trunk not registered, calls get `503 (Service Unavailable)`.
- **Incoming calls.** The SBC's INVITE **rings every registered device**. The
  first device to answer takes the call.
  - Other devices are cancelled, or hung up if their answer crosses the
    CANCEL.
  - If every device rejects, the caller gets `486 (Busy Here)` (when one was busy),
    otherwise `480 (Temporarily Unavailable)`.
  - The caller's CANCEL stops every device.
  - An incoming call while the line is busy gets `486 (Busy Here)`.
- **In-call handling.** Each leg is its own dialog. sippr answers session
  refresh re-INVITEs, UPDATE, INFO and OPTIONS itself, with the SDP the leg
  already has. A device's hold re-INVITE re-points the relay. A BYE on either
  leg hangs up the other.
- **RTP relay.** Each call takes one port pair from a configurable pool,
  bound on *both* interfaces: a public socket facing the SBC and a private
  socket facing the device. Each side's SDP points at the relay on its own
  interface.
  - RTP uses an even port and RTCP the port above it (or an `a=rtcp:` port,
    [RFC 3605](https://www.rfc-editor.org/info/rfc3605/)).
  - RTP Packets are forwarded verbatim, with no parsing and no buffering.
  - Each leg's peer is seeded from its SDP. The first packet latches the
    peer, gated by the side's CIDR allow-list, and other sources are then
    dropped. This guards against RTP injection.
  - A call with no media for 300 s is hung up.
- **[RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.txt) transaction layer.** UDP retransmission with exponential backoff
  (Timers A/B/E/F), and Timer C with CANCEL for a ringing INVITE.
  - Every final response to an INVITE is ACKed, and a `2xx` sippr sends is
    retransmitted until the ACK arrives.
  - Retransmitted requests get the stored response.
  - Malformed requests get `400 (Bad Request)`.
- **NAT keepalives.** A device's [RFC 5626 CRLF keepalive](https://www.rfc-editor.org/info/rfc5626/) (`\r\n\r\n`) gets a
  `\r\n` reply, which keeps devices behind NAT reachable. Other
  whitespace-only datagrams are ignored silently.
- **Single-interface mode.** Public and private may share one interface;
  `private_allowed_cidrs` then tells devices from the provider.
- **CIDR allow-lists** per interface. A rejected request gets `403 (Forbidden)`; a
  rejected response is dropped.
- **DSCP marking.** SIP and RTP have separate DSCP values, applied via
  `IP_TOS`.
- **Address tracking.** The interface addresses are checked every 30s. When
  one changes, for example a DHCP-assigned public address, sippr rebinds the
  socket and registers the trunk afresh from the new address. A call in
  progress on the old address ends.
- **Behind a NAT.** The SBC's REGISTER replies report the address it sees
  sippr at (`received`/`rport`, [RFC 3581](https://www.rfc-editor.org/info/rfc3581/)). When that differs from the
  interface address, sippr advertises it to the SBC (Contact, Via and SDP)
  and registers again, and it follows changes on every refresh. See
  "Running behind a NAT".
- **SIGHUP hot reload** *without dropping calls*. A SIP socket is re-bound
  only when its address changed. Changed trunk settings trigger a fresh
  registration. Devices removed from the config are forgotten.
- **Privilege drop.** sippr runs as root only long enough to bind its
  sockets, then drops to `nobody` (or a configured user), including root's
  supplementary groups.
- **Daemon mode.** `--daemon` double-forks into the background. `--pidfile`,
  `--log-file`, `--syslog` and `--sip-log` keep it controllable and
  observable.

---

## How it works

```
        PUBLIC INTERFACE                              PRIVATE INTERFACE
   ┌──────────────────────────┐                ┌──────────────────────────┐
   │  Provider SBC            │                │  Local devices           │
   │  (trunk registrar)       │                │  (register with sippr)   │
   └────────────┬─────────────┘                └────────────┬─────────────┘
          SIP + RTP                                    SIP + RTP
   ┌────────────┴──────────────────────────────────────────┴──────────────┐
   │                               sippr                                  │
   │  Trunk: REGISTER + digest     ┌───────────────┐  Registrar: digest,  │
   │  refresh, backoff, failover   │  Call (B2BUA) │  bindings in         │
   │                               │  trunk leg ⇄  │  registrations.json  │
   │  trunk dialog ◄──────────────►│  device leg(s)│◄──► device dialog(s) │
   │                               └───────┬───────┘                      │
   │                RTP relay: public socket ⇄ private socket             │
   └──────────────────────────────────────────────────────────────────────┘
```

**One event loop.** All of sippr's state is owned by a single event loop on a
single-threaded runtime: the trunk registration, device bindings,
transactions, the call and its RTP sockets, and the port pool.
- The loop waits on both SIP sockets, the call's media sockets, the earliest
  timer and a control channel.
- It handles each event to completion, so there are no locks and no races
  between handlers.
- Only DNS lookups and state-file writes run off the loop. They report back
  through the control channel, as do SIGHUP and shutdown.

**Two dialogs per call.** Nothing passes from one side to the other verbatim.
sippr is the UAC or UAS on each leg, with its own Call-IDs, tags, CSeqs and
Contact. Status codes and SDP are carried across, and the SDP is re-pointed at
the relay. The SBC only ever sees the trunk identity; the devices only ever
see sippr.

**Media path.** When a call starts, the engine takes a port pair from the pool
and binds it on both interface addresses. Whatever arrives on the private
socket leaves through the public socket toward the SBC, and the other way
round. The receiving socket alone gives the direction, and every packet leaves
with the source address that side's SDP advertised.

---

## Command-line parameters

```
sippr [OPTIONS]

Options:
  -c, --config <CONFIG>    Path to sippr.toml (default: sippr.toml next to the executable)
      --state <STATE>      Path to the device registration state file (overrides the config value)
  -l, --log-level <LOG_LEVEL>
                           Log filter, e.g. `sippr=debug` or `info`. (env: RUST_LOG)
                           [default: info]
      --daemon             Detach from the terminal and run in the background
                           (double-fork daemon)
      --pidfile <PIDFILE>  Write the process ID to this file on startup; removed
                           on clean shutdown
      --log-file <PATH>    Write log output to this file instead of stderr
      --syslog             Send log output to syslog instead of stderr
      --sip-log            Pretty-print every received and sent SIP packet into
                           the log
  -h, --help               Print help
  -V, --version            Print version
```

### `--config` / `-c`

Path to the TOML configuration file. Defaults to `sippr.toml` **next to the
executable**, so a standard deployment needs no flag at all.

```bash
sippr                                   # uses ./sippr.toml (or the exe-dir one)
sippr --config /usr/local/etc/sippr.toml
sippr -c /etc/sippr/prod.toml
```

### `--state`

Overrides the device registration state file from the config
(`registrar.state_file`).

```bash
sippr --state /var/db/sippr/registrations.json
```

### `--log-level` / `-l`

An `env_logger` filter directive. Accepts a plain level (`info`, `debug`) or a
per-target filter (`sippr=debug`). Also reads the `RUST_LOG` environment
variable. Default `info`.

```bash
sippr -l debug                  # everything at debug
sippr -l sippr=debug            # only sippr at debug, rest at info
RUST_LOG=sippr=trace sippr      # via environment
sippr -l warn                   # quiet
```

### `--daemon`

Double-fork into the background: the original process exits immediately, the
daemon is reparented to init in its own session, `chdir("/")`, `umask(022)`, and
stdio is redirected to `/dev/null`. Because daemon-mode stdio goes to
`/dev/null`, pair it with `--pidfile` (to learn the PID), `--log-file` or
`--syslog` (to keep the logs), or run in the foreground to watch them on the
terminal.

```bash
sippr --daemon --pidfile /var/run/sippr.pid   # background + record the PID
sippr --daemon --syslog                       # background + log to syslog
pkill sippr                                   # stop it
kill "$(cat /var/run/sippr.pid)"              # stop it by PID
```

### `--pidfile`

Write the PID to a file on startup and remove it when the process shuts down
cleanly. The file is handed to the privilege-drop user; if that user cannot
unlink it (e.g. `/var/run` is root-owned), the file is emptied instead.

```bash
sippr --daemon --pidfile /var/run/sippr.pid
```

### `--log-file`

Write log output to a file (opened in append mode) instead of stderr.

```bash
sippr --daemon --log-file /var/log/sippr.log
```

### `--syslog`

Send log output to syslog instead of stderr. Each record goes out at the
matching syslog priority (`ERROR`→`LOG_ERR`, `WARN`→`LOG_WARNING`,
`INFO`→`LOG_INFO`, `DEBUG`/`TRACE`→`LOG_DEBUG`)

```bash
sippr --daemon --syslog    # logs land in the system log
```

### `--sip-log`

Pretty-print every SIP packet into the log: a header line naming the
interface the packet traverses — `[public]` or `[private]` — plus the
datagram size.
Both interfaces are covered: the private side shows the devices' dialogs and
the public side shows the trunk's.

```bash
sippr --daemon --log-file /var/log/sippr.log --sip-log
```

Each packet appears as a header line followed by the indented message, e.g.:

```
[..] INFO [public] Sent to 203.0.113.10:5060 (412 bytes)
	REGISTER sip:voip.example.net SIP/2.0
	Via: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bK…;rport
	From: <sip:+41441234567@voip.example.net>;tag=…
	…
```

### `-h` / `--help`, `-V` / `--version`

Standard clap-generated help and version.

---

## Configuration

A TOML file (see [`sippr.toml`](sippr.toml) for the full annotated sample).

### `[sip.listen.public]` and `[sip.listen.private]` — *required*

The two SIP endpoints. `interface` is the only required field; `port` defaults
to **5060**.

```toml
[sip.listen.public]
interface = "vlan0.1.10"      # ISP-facing interface (resolved via getifaddrs)
port = 5060                    # optional, default 5060

[sip.listen.private]
interface = "vlan0.1.20"      # phone-facing interface
port = 5060
```

**Single interface.** Both sections may name the same interface and port. sippr then uses one SIP socket and one relay socket per media port, and decides each
packet's side from its source:
- the trunk's SBC addresses are always public;
- sources in `private_allowed_cidrs` are devices;
- anything else is public, where devices may not register (`403`).

`private_allowed_cidrs` is required in this mode: without it every source
would count as a device, so sippr refuses to start.

```toml
[sip.listen.public]
interface = "eth0"
[sip.listen.private]
interface = "eth0"

[interfaces]
private_allowed_cidrs = ["192.168.1.0/24"]   # the devices
public_allowed_cidrs = ["203.0.113.0/24"]    # the SBC (recommended)
```

### `[sip]`

```toml
[sip]
dscp = 24        # IP_TOS DSCP for SIP, 0..=63 (applied as dscp << 2 → 0x60)
```

### `[rtp]`

```toml
[rtp]
port_range = [7070, 7089]      # inclusive UDP port pool for the RTP relay
dscp = 46                      # IP_TOS DSCP for RTP, 0..=63 (46 = EF → 0xb8)
```

- **`port_range`** — the pool each call's relay ports are drawn from: an even
  RTP port plus the RTCP port above it, both bound on both interfaces. The
  trunk carries one call at a time, so two ports are enough.
- **`dscp`** — `46` = EF (expedited forwarding) for voice.

### `[privileges]`

```toml
[privileges]
user = "nobody"                # a user name, or a numeric uid like "65534"
```

When running as **root**, sippr drops to this user, *after* binding its SIP sockets. Because the dropped user then writes the state file, its directory must be writable by it.

### `[trunk]` — *required*

The SIP trunk sippr registers with the provider.

```toml
[trunk]
proxy = "sbc.example.net:5060"   # SBC host:port (IP or DNS name)
domain = "ims.example.net"            # SIP domain / registrar
username = "+15550100100"             # AOR user part and caller ID
# auth_username = "..."               # digest user name, if different
password = "secret"
expires = 1800                        # requested lifetime, s (default 3600, min 60)
user_agent = "ExampleUA/1.0"   # User-Agent toward the SBC (optional)
```

- **`proxy`** — a DNS name is resolved for each registration, to all
  of its addresses. A request with no response at all for 4s is re-sent to
  the next available address. The address that accepted the registration is used for calls.
- **`password`** — the trunk credentials sippr answers the registrar's and
  the SBC's digest challenges with.
- **`expires`** — the lifetime requested; the registrar may grant less. sippr refreshes at 80 % of the granted value.
- **`username`** — the trunk identity. The AOR is
  `sip:<username>@<domain>`, the Contact is `<sip:<username>@<public ip:port>>`.
- **`user_agent`** — sent on every request to the SBC.

### `[registrar]`

```toml
[registrar]
realm = "sippr"                      # digest realm presented to devices (default "sippr")
max_expires = 3600                   # cap on a device's registration lifetime, s
state_file = "registrations.json"    # relative paths resolve against the config file
```

### `[[devices]]`

One table per local device. Each device registers with its own credentials.
Incoming calls ring every registered device.

```toml
[[devices]]
username = "phone1"
password = "secret-1"

[[devices]]
username = "kitchen"
password = "secret-2"
```

Configure each device with sippr's private address as its registrar and
outbound proxy, and with this user name as both its *user name* and
*authentication name*. Calls are placed by dialling the number: the user part
of the Request-URI (or a `tel:` number) is called through the trunk. Add or remove devices and send SIGHUP; a removed device's registration
is dropped.

### `[interfaces]`

Per-interface SIP source filters (a source outside the list gets a `403 (Forbidden)`).
Empty list = allow any. On a single interface, `private_allowed_cidrs` also
decides which sources are devices, and must not be empty.

```toml
[interfaces]
public_allowed_cidrs = ["203.0.113.0/24"]              # ISP side
private_allowed_cidrs = ["192.168.1.0/24", "10.0.0.0/8"]  # phone side
```

---

## Crates used

sippr deliberately prefers focused crates over monoliths, and hand-rolls where a
crate would drag in disproportionate weight. Nothing pulls in TLS, and
`tokio`'s features are pinned to exactly what's used.

| Crate | Role |
|---|---|
| **tokio** | Async runtime + event loop. Single-threaded (`current_thread`) runtime; features pinned to `rt`, `net`, `time`, `sync`, `signal`, `macros` — no TLS, no `fs`/`process`. |
| **sip-header** | Typed SIP message parsing, mutation and serialisation (Via, Contact, From/To, …). |
| **sip-uri** | `sip:` and `tel:` URI parsing (native `tel:` support removes a byte-level preprocessing hack). |
| **clap** | CLI argument parsing (derive, `env`, `wrap_help`). |
| **serde** + **toml** | TOML configuration schema (deserialize + validate). |
| **serde_ignored** | Warns about unknown config keys. |
| **serde_json** | Registration state file (`registrations.json`). |
| **ipnet** | CIDR parsing and matching (`IpNet`, re-exported as `Cidr`). |
| **if-addrs** | `getifaddrs()` — resolve an interface name to its IPv4 address. |
| **socket2** | `setsockopt`: `IP_TOS` (DSCP), `SO_REUSEADDR` (SIP sockets), non-blocking. |
| **md-5** | MD5 for SIP digest authentication (trunk client and device registrar). |
| **libc** | `localtime_r` (log timestamps); `fork`/`setsid`/`chdir`/`umask`/`open`/`dup2` (daemonize); `getpwnam`/`getpwuid`/`setgid`/`setuid` (privilege drop); `openlog`/`syslog` (the `--syslog` target). Already in the tree via tokio, so it costs no extra binary size. |
| **log** + **env_logger** | Logging facade + stderr backend (`default-features = false`; a custom format prints a *local* timestamp without the UTC offset). |
| **anyhow** | Ergonomic single-binary error handling (`Result`, `context`, `bail`). |

### Hand-rolled (no crate)

- **UDP transaction layer** — retransmit timers, dedup, Timer B/C/F (RFC 3261).
- **SIP digest** — challenge/response parsing and computation (RFC 2617).
- **SDP rewriting** — line-based `c=`/`o=`/`m=`/`a=rtcp:` re-pointing at the relay.
- **RTP relay** — forwards datagrams verbatim; it never parses RTP.
- **Random identifiers** — tags, Via branches, Call-IDs and cnonces: a counter
  hashed under std's OS-seeded `RandomState` key (SipHash).
- **Log timestamp, daemonize, privilege drop, syslog target** — `libc` calls
  that a dedicated crate would outweigh.

---

## Building

Requires a Rust toolchain (edition 2021). The release profile is optimised for
size: `strip`, `lto`, `codegen-units = 1`, `panic = "abort"`.

```bash
cargo build            # debug
cargo test             # unit + in-process integration tests
cargo build --release  # ~1.4 MiB (Linux aarch64)
```

The binary is self-contained. Deploy it with its `sippr.toml` and run it, for
example:

```bash
./sippr --daemon --log-file /var/log/sippr.log --pidfile /var/run/sippr.pid
```

### Container image

A multi-stage [`Dockerfile`](Dockerfile) builds a static binary and
copies it onto a `FROM scratch` image. The image holds only `/sippr`, the
sample `/etc/sippr/sippr.toml`, and the empty state directory `/var/lib/sippr`. 

```bash
docker build -t sippr .
docker run -d --name sippr --network host --restart unless-stopped \
  -v /path/to/sippr.toml:/etc/sippr/sippr.toml:ro \
  -v sippr-state:/var/lib/sippr \
  sippr
docker logs -f sippr          # the log, on stderr
docker kill -s HUP sippr      # reload sippr.toml
```

- **Foreground, PID 1.** sippr is not daemonized in the container, and logs
  to stderr. `docker stop` (SIGTERM) unregisters the trunk and saves the
  device registrations.
- **`--network host` is required.** sippr resolves its listen addresses from
  the host's interface names (`[sip.listen.*] interface`), binds the RTP port
  range on them, and follows their address changes. A host that reaches the
  SBC through a router is covered in "Running behind a NAT".
- **Configuration:** mount your own `sippr.toml` over
  `/etc/sippr/sippr.toml`.
- **Time zone:** log timestamps are local time; set `TZ` (e.g.
  `-e TZ=Europe/Amsterdam`). Without it they are UTC.
- **State:** device registrations are kept in `/var/lib/sippr`; mount a volume
  there so they survive a container restart. The directory is owned by
  `nobody` (uid 65534), the default `privileges.user`.

## Signals

| Signal | Action |
|---|---|
| **SIGHUP** | Re-read `sippr.toml`, re-bind SIP sockets whose address or port changed, and hot-swap CIDR lists, DSCP, devices and the port pool range **without dropping calls**. Changed trunk settings trigger a fresh registration. On a parse error the old config is kept and the error is logged. |
| **SIGTERM** / **SIGINT** | Unregister the trunk, flush the device registrations to disk and exit. |

---

## Testing

`cargo test` runs the whole suite in-process — no network stack required:

- **`digest.rs`** — RFC 2617 vector, challenge parsing, client/server round trip.
- **`sdp.rs`** — SDP media extraction and re-pointing at the relay.
- **`transaction.rs`** — timer state machine: Timer A/B/E/F, Timer C + CANCEL, failover.
- **`relay.rs`** — peer latching, injection guard, allow-list gating.
- **`util.rs`** — tags, responses, CANCEL and ACK construction, `--sip-log` formatting.
- **`cidr.rs`** — boundary IPs.
- **`config.rs`** — defaults, missing/invalid keys.
- **`engine/tests.rs`** — a real engine against a fake SBC and fake devices
  on loopback:
  - trunk registration with digest and its refresh schedule;
  - device authentication;
  - an outgoing call with `407`, early media, RTP both ways and BYE;
  - `486` for a second caller;
  - CANCEL in both directions;
  - an incoming call ringing every device, with the first answer winning and
    a late second answer hung up;
  - all devices rejecting, and no device registered;
  - a session refresh answered locally;
  - re-registering from a new public address;
  - CRLF keepalives.
- **`main.rs`** — user resolution (name / numeric uid / unknown) and the
  privilege-drop skip path.

**Known limitations:**
- No PRACK / `100rel` support; the provider offers it but doesn't require it.
- sippr doesn't negotiate session timers in its own `200` responses; it
  answers the far end's refresh re-INVITEs instead.
- A device's hold re-INVITE re-points the relay but isn't signalled to the
  SBC.
- UDP only, IPv4 only, one call at a time on the trunk.
