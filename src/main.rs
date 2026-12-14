//! sippr — SIP trunk B2BUA for local devices, with a UDP RTP relay.

use std::{io::Write, net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::{bail, Context, Result};
use clap::Parser;

mod config;
mod net {
    pub mod cidr;
    pub mod socket;
}
mod rtp;
use net::socket;
mod sip;
mod state;

use config::Config;
use sip::engine::{Control, Endpoint, Engine, Side};
use state::State;

#[derive(Parser)]
#[command(
    name = "sippr",
    version,
    about = "SIP trunk B2BUA for local devices, with a UDP RTP relay"
)]
struct Cli {
    /// Path to sippr.toml (default: sippr.toml next to the executable).
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// Path to the device registration state file (overrides the config value).
    #[arg(long)]
    state: Option<PathBuf>,
    /// Log filter, e.g. `sippr=debug` or `info`. (env: RUST_LOG)
    #[arg(short, long, env = "RUST_LOG", default_value = "info")]
    log_level: String,
    /// Detach from the terminal and run in the background (double-fork daemon).
    #[arg(long)]
    daemon: bool,
    /// Write the process ID to this file on startup; removed on clean shutdown.
    #[arg(long, value_name = "PIDFILE")]
    pidfile: Option<PathBuf>,
    /// Write log output to this file instead of stderr.
    #[arg(long, value_name = "PATH")]
    log_file: Option<PathBuf>,
    /// Send log output to syslog instead of stderr.
    #[arg(long)]
    syslog: bool,
    /// Pretty-print every received and sent SIP packet into the log.
    #[arg(long)]
    sip_log: bool,
}

/// Default config location: `sippr.toml` in the executable's directory.
fn default_config_path() -> PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    exe_dir.join("sippr.toml")
}

/// Current local time as `YYYY-MM-DD HH:MM:SS` via `localtime_r`
/// (`libc` is already in the tree via tokio, so this costs nothing).
fn local_timestamp() -> String {
    // time_t is inferred from localtime_r (naming it is deprecated on musl,
    // whose time_t width changes); try_into fits any width.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| d.as_secs().try_into().ok())
        .unwrap_or(0);
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: `tm` is zero-initialised and outlives the call; `now` is a valid pointer.
    let ok = unsafe { libc::localtime_r(&now, &mut tm) };
    if ok.is_null() {
        return String::new();
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
    )
}

fn main() -> Result<()> {
    let mut cli = Cli::parse();
    // Resolve paths before daemonize() chdirs to "/", so a relative
    // --config/--state still works once we're in the background.
    if let Some(p) = &mut cli.config {
        *p = std::path::absolute(&*p)?;
    }
    if let Some(p) = &mut cli.state {
        *p = std::path::absolute(&*p)?;
    }
    if let Some(p) = &mut cli.pidfile {
        *p = std::path::absolute(&*p)?;
    }
    if let Some(p) = &mut cli.log_file {
        *p = std::path::absolute(&*p)?;
    }
    let mut status_pipe = if cli.daemon { Some(daemonize()?) } else { None };
    // Build the runtime only after daemonizing (a fork() inside a live
    // runtime would leave the child without its threads). One thread is all
    // the event loop needs; DNS lookups and state writes use the blocking pool.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("building tokio runtime")?;
    let res = runtime.block_on(run(cli, &mut status_pipe));
    if let (Err(e), Some(pipe)) = (&res, status_pipe.take()) {
        pipe.fail(&format!("{e:#}"));
    }
    res
}

/// Write-end of the daemon startup status pipe. Closed with `ready()` once
/// sockets are bound and privileges dropped; `fail()` sends an error back to
/// the waiting parent so `--daemon` never exits 0 on startup failure.
struct DaemonStatus(std::fs::File);

impl DaemonStatus {
    fn ready(mut self) {
        let _ = self.0.write_all(&[0]);
    }

    fn fail(mut self, msg: &str) {
        let _ = self.0.write_all(&[1]);
        let _ = self.0.write_all(msg.as_bytes());
    }
}

/// Detach from the terminal and run in the background: double-fork, new
/// session, chdir to "/", umask 022, stdio to /dev/null. The parent waits on a
/// status pipe until the daemon finishes startup (or reports an error).
fn daemonize() -> Result<DaemonStatus> {
    use std::os::unix::io::FromRawFd;

    let os_err = |what: &str| -> anyhow::Error {
        anyhow::anyhow!("{what}: {}", std::io::Error::last_os_error())
    };
    let mut fds = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } == -1 {
        return Err(os_err("pipe"));
    }
    let (read_fd, write_fd) = (fds[0], fds[1]);

    // First fork: the original process waits for the grandchild's startup
    // status so config/bind/privilege errors exit non-zero on the caller.
    match unsafe { libc::fork() } {
        -1 => {
            unsafe {
                libc::close(read_fd);
                libc::close(write_fd);
            }
            return Err(os_err("fork"));
        }
        0 => {
            unsafe { libc::close(read_fd) };
        }
        _ => {
            unsafe { libc::close(write_fd) };
            let mut reader = unsafe { std::fs::File::from_raw_fd(read_fd) };
            let mut buf = Vec::new();
            let _ = std::io::Read::read_to_end(&mut reader, &mut buf);
            if buf.first() == Some(&0) {
                std::process::exit(0);
            }
            if buf.len() > 1 {
                eprintln!("sippr: {}", String::from_utf8_lossy(&buf[1..]));
            } else {
                eprintln!("sippr: daemon failed during startup");
            }
            std::process::exit(1);
        }
    }
    // New session: drop the controlling terminal.
    if unsafe { libc::setsid() } == -1 {
        return Err(os_err("setsid"));
    }
    // Second fork: a session leader could still reacquire a controlling
    // terminal; a non-leader never can, so no tty can ever SIGHUP us.
    match unsafe { libc::fork() } {
        -1 => return Err(os_err("fork")),
        0 => {} // grandchild continues as the daemon
        _ => std::process::exit(0),
    }
    // Don't pin a mountpoint via the working directory.
    if unsafe { libc::chdir(c"/".as_ptr()) } == -1 {
        return Err(os_err("chdir"));
    }
    unsafe { libc::umask(0o022) };
    // stdin/stdout/stderr -> /dev/null.
    let null = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR, 0) };
    if null == -1 {
        return Err(os_err("open /dev/null"));
    }
    unsafe {
        libc::dup2(null, 0);
        libc::dup2(null, 1);
        libc::dup2(null, 2);
        if null > 2 {
            libc::close(null);
        }
    }
    Ok(DaemonStatus(unsafe {
        std::fs::File::from_raw_fd(write_fd)
    }))
}

/// Drop privileges to `spec` — a user name (`"nobody"`) or numeric uid —
/// when running as root. A non-root process is already unprivileged, so it
/// keeps its current user. The supplementary groups are reduced to the
/// target gid and setgid runs before setuid: once we drop to a non-root uid
/// we can no longer change groups. `pidfile`, created as root, is handed to
/// the target user so the daemon can remove it on shutdown.
fn drop_privileges(spec: &str, pidfile: Option<&std::path::Path>) -> Result<()> {
    let euid = unsafe { libc::geteuid() };
    if euid != 0 {
        log::info!("not root (euid {euid}); keeping current user, no privilege drop");
        return Ok(());
    }
    let (uid, gid) = resolve_user(spec)?;
    let os_err = |what: &str| -> anyhow::Error {
        anyhow::anyhow!("{what}: {}", std::io::Error::last_os_error())
    };
    if let Some(path) = pidfile {
        std::os::unix::fs::chown(path, Some(uid), Some(gid))
            .with_context(|| format!("chown pidfile {}", path.display()))?;
    }
    // Drop root's supplementary groups (wheel, operator, …) first.
    if unsafe { libc::setgroups(1, &gid) } == -1 {
        return Err(os_err("setgroups"));
    }
    if unsafe { libc::setgid(gid) } == -1 {
        return Err(os_err("setgid"));
    }
    if unsafe { libc::setuid(uid) } == -1 {
        return Err(os_err("setuid"));
    }
    log::info!("dropped privileges to {spec} (uid {uid}, gid {gid})");
    Ok(())
}

/// Resolve a user name or numeric uid to its `(uid, gid)`.
fn resolve_user(spec: &str) -> Result<(libc::uid_t, libc::gid_t)> {
    let spec = spec.trim();
    if let Ok(uid) = spec.parse::<libc::uid_t>() {
        // Numeric uid: use it directly, looking up the passwd entry's gid
        // when one exists (falling back to the uid itself).
        return Ok((uid, pw_gid(uid).unwrap_or(uid)));
    }
    let c = std::ffi::CString::new(spec).context("user name contains a NUL byte")?;
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    if pw.is_null() {
        bail!("privileges.user {spec:?} not found in passwd");
    }
    let pw = unsafe { &*pw };
    Ok((pw.pw_uid, pw.pw_gid))
}

/// The gid of `uid`'s passwd entry, if one exists.
fn pw_gid(uid: libc::uid_t) -> Option<libc::gid_t> {
    let pw = unsafe { libc::getpwuid(uid) };
    if pw.is_null() {
        return None;
    }
    Some(unsafe { (*pw).pw_gid })
}

/// Removes the pidfile when it goes out of scope, so a daemon that stops —
/// clean shutdown or startup error — leaves no stale file behind. Held for the
/// whole of `run()`; its `Drop` fires as `run()` returns. Unlinking needs
/// write access to the directory, which a privilege-dropped daemon usually
/// lacks in `/var/run`; it then empties the file (it owns it, see
/// `drop_privileges`), so no stale PID remains.
struct PidFileGuard(PathBuf);
impl Drop for PidFileGuard {
    fn drop(&mut self) {
        if std::fs::remove_file(&self.0).is_err() {
            let _ = std::fs::write(&self.0, "");
        }
    }
}

/// Splits a formatted log line — `"[<timestamp>] <LEVEL> <message>"` — into the
/// syslog priority its level implies and the message body. The timestamp and
/// level are dropped here: syslog adds its own timestamp and carries the level
/// in the priority. An unrecognised level falls back to `LOG_INFO`.
fn split_log_line(line: &str) -> (libc::c_int, String) {
    let rest = line.split_once("] ").map_or(line, |(_, r)| r);
    let (level, msg) = rest.split_once(' ').unwrap_or((rest, ""));
    let prio = match level {
        "ERROR" => libc::LOG_ERR,
        "WARN" => libc::LOG_WARNING,
        "INFO" => libc::LOG_INFO,
        "DEBUG" | "TRACE" => libc::LOG_DEBUG,
        _ => libc::LOG_INFO,
    };
    (prio, msg.trim_end().to_owned())
}

/// An `env_logger` target that forwards each formatted record to syslog, for
/// `--syslog`. Daemon mode sends stdio to `/dev/null`, so this is how logs
/// reach syslogd (and thus `/var/log/daemon.log` et al.) in the background.
struct SyslogWriter;
impl Write for SyslogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let (prio, msg) = split_log_line(&String::from_utf8_lossy(buf));
        let cmsg = std::ffi::CString::new(msg.as_str())
            .unwrap_or_else(|_| std::ffi::CString::new("(log line contained a NUL)").unwrap());
        // SAFETY: the format string is a static C string and `cmsg` outlives the call.
        unsafe { libc::syslog(prio, c"%s".as_ptr(), cmsg.as_ptr()) };
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Bind one side's SIP socket on its interface's current IPv4 address.
fn bind_side(
    side: Side,
    ep: &config::InterfaceEndpoint,
    dscp: Option<config::Dscp>,
) -> Result<Endpoint> {
    let label = side.label();
    let ip = socket::interface_ipv4(&ep.interface)
        .with_context(|| format!("resolving {label} interface {}", ep.interface))?;
    let addr = SocketAddr::new(ip, ep.port);
    let sock = Arc::new(socket::bind_udp(addr, dscp, true)?);
    match dscp {
        Some(d) => log::info!("{label}: listening on {addr} (dscp {d})"),
        None => log::info!("{label}: listening on {addr}"),
    }
    Ok(Endpoint {
        side,
        socket: sock,
        addr,
    })
}

async fn run(cli: Cli, daemon_status: &mut Option<DaemonStatus>) -> Result<()> {
    // Choose the log sink: syslog (--syslog), a file (--log-file), or stderr.
    // A Pipe target is written per record, so a long-running daemon sees each
    // line immediately rather than on exit.
    let target = if cli.syslog {
        // SAFETY: the ident is a static C string; openlog runs before any syslog().
        unsafe { libc::openlog(c"sippr".as_ptr(), libc::LOG_PID, libc::LOG_DAEMON) };
        env_logger::Target::Pipe(Box::new(SyslogWriter))
    } else if let Some(path) = &cli.log_file {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("opening log file {}", path.display()))?;
        env_logger::Target::Pipe(Box::new(file))
    } else {
        env_logger::Target::Stderr
    };
    env_logger::Builder::new()
        .parse_filters(&cli.log_level)
        .format(|buf, record| {
            writeln!(
                buf,
                "[{}] {} {}",
                local_timestamp(),
                record.level(),
                record.args()
            )
        })
        .target(target)
        .init();

    // Record the PID so `kill $(cat …)` (or an rc.d script) can find us; the
    // guard removes the file when run() returns, so a stopped daemon leaves
    // no stale pidfile behind.
    let _pidfile_guard = if let Some(path) = &cli.pidfile {
        std::fs::write(path, format!("{}\n", std::process::id()))
            .with_context(|| format!("writing pidfile {}", path.display()))?;
        Some(PidFileGuard(path.clone()))
    } else {
        None
    };

    let config_path = cli.config.unwrap_or_else(default_config_path);
    let cfg = Config::load(&config_path)?;
    log::info!("loaded config {}", config_path.display());

    let state_path = cli.state.unwrap_or_else(|| {
        let base = config_path
            .parent()
            .unwrap_or(std::path::Path::new("."))
            .to_path_buf();
        base.join(&cfg.registrar.state_file)
    });
    let st = State::load(&state_path)?;
    log::info!(
        "loaded state {} ({} device registrations, {} active)",
        state_path.display(),
        st.len(),
        st.active(std::time::Instant::now()).count()
    );

    let pub_ep = bind_side(Side::Public, &cfg.sip.listen.public, cfg.sip.dscp)?;
    let priv_ep = if cfg.single_interface() {
        log::info!("private: sharing the public socket (single interface)");
        as_private(&pub_ep)
    } else {
        bind_side(Side::Private, &cfg.sip.listen.private, cfg.sip.dscp)?
    };

    // Drop root now that the SIP sockets are bound (binding ports < 1024
    // needs root; the per-call RTP ports stay above 1024). A non-root
    // process is already unprivileged and keeps its user.
    drop_privileges(&cfg.privileges.user, cli.pidfile.as_deref())?;
    if let Some(status) = daemon_status.take() {
        status.ready();
    }

    // The engine is a single event loop owning all SIP state; everything
    // below talks to it only through its control channel.
    let mut current = cfg.clone();
    let mut endpoints = (pub_ep.clone(), priv_ep.clone());
    let engine = Engine::new(cfg, st, pub_ep, priv_ep, cli.sip_log);
    let ctrl = engine.control();
    let engine_task = tokio::spawn(engine.run());

    // Run until signalled. SIGHUP hot-swaps config + sockets without
    // dropping calls; SIGTERM/SIGINT unregister the trunk and flush the
    // device registrations.
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    // Interface addresses may change under us (a DHCP-assigned public
    // address): poll them and rebind + re-register as on SIGHUP.
    let mut addr_check = tokio::time::interval(ADDR_CHECK);
    addr_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    addr_check.tick().await;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = terminate.recv() => break,
            _ = addr_check.tick() => {
                let moved = [
                    (&endpoints.0, &current.sip.listen.public),
                    (&endpoints.1, &current.sip.listen.private),
                ]
                .into_iter()
                .filter_map(|(ep, listen)| {
                    let ip = socket::interface_ipv4(&listen.interface).ok()?;
                    (ip != ep.addr.ip()).then(|| {
                        log::warn!(
                            "{}: interface {} address changed {} → {ip}; rebinding",
                            ep.side.label(),
                            listen.interface,
                            ep.addr.ip()
                        )
                    })
                })
                .count();
                if moved == 0 {
                    continue;
                }
                endpoints = rebind_both(&endpoints, &current, &current);
                let _ = ctrl.send(Control::Reload {
                    config: Box::new(current.clone()),
                    public: endpoints.0.clone(),
                    private: endpoints.1.clone(),
                });
            }
            _ = hup.recv() => {
                let new_cfg = match Config::load(&config_path) {
                    Ok(c) => c,
                    Err(e) => {
                        log::error!("SIGHUP: reload failed, keeping old config: {e:#}");
                        continue;
                    }
                };
                log::info!("SIGHUP: reloaded {}", config_path.display());
                endpoints = rebind_both(&endpoints, &current, &new_cfg);
                current = new_cfg.clone();
                let _ = ctrl.send(Control::Reload {
                    config: Box::new(new_cfg),
                    public: endpoints.0.clone(),
                    private: endpoints.1.clone(),
                });
            }
        }
    }
    log::info!("shutting down");
    let (done, flushed) = tokio::sync::oneshot::channel();
    let _ = ctrl.send(Control::Shutdown(done));
    let result = flushed.await.unwrap_or_else(|_| Ok(()));
    let _ = engine_task.await;
    result
}

/// How often the interface addresses are checked for a change.
const ADDR_CHECK: std::time::Duration = std::time::Duration::from_secs(30);

/// The public endpoint's socket, used as the private one (single interface).
fn as_private(public: &Endpoint) -> Endpoint {
    Endpoint {
        side: Side::Private,
        ..public.clone()
    }
}

/// Re-bind both sides; on a single interface the private side shares the
/// public socket (binding the address twice would split its traffic).
fn rebind_both(cur: &(Endpoint, Endpoint), old: &Config, new: &Config) -> (Endpoint, Endpoint) {
    let public = rebind(&cur.0, &new.sip.listen.public, old, new);
    let private = if new.single_interface() {
        as_private(&public)
    } else if old.single_interface() {
        bind_side(Side::Private, &new.sip.listen.private, new.sip.dscp).unwrap_or_else(|e| {
            log::error!("private: binding failed, keeping the shared socket: {e:#}");
            as_private(&public)
        })
    } else {
        rebind(&cur.1, &new.sip.listen.private, old, new)
    };
    (public, private)
}

/// SIGHUP / address change: re-bind a side's SIP socket only when its interface address or
/// port changed, so an unchanged socket (the common case) is never re-bound
/// while still open; otherwise just apply a changed DSCP. On failure the old
/// socket is kept.
fn rebind(
    cur: &Endpoint,
    listen: &config::InterfaceEndpoint,
    old: &Config,
    new: &Config,
) -> Endpoint {
    let label = cur.side.label();
    match socket::interface_ipv4(&listen.interface) {
        Ok(ip) if SocketAddr::new(ip, listen.port) == cur.addr => {
            if new.sip.dscp != old.sip.dscp {
                if let Err(e) = socket::set_dscp(&cur.socket, new.sip.dscp) {
                    log::warn!("{label}: DSCP update failed: {e:#}");
                }
            }
            cur.clone()
        }
        _ => bind_side(cur.side, listen, new.sip.dscp).unwrap_or_else(|e| {
            log::error!("{label}: rebinding failed, keeping old socket: {e:#}");
            cur.clone()
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_user_by_name() {
        // "nobody" exists on both Linux and FreeBSD.
        let (uid, _gid) = resolve_user("nobody").expect("nobody should resolve via getpwnam");
        // It is a real unprivileged account, never root.
        assert_ne!(uid, 0);
    }

    #[test]
    fn resolve_user_numeric_uid() {
        let (uid, gid) = resolve_user("4242").unwrap();
        assert_eq!(uid, 4242);
        // No passwd entry for 4242, so the gid falls back to the uid.
        assert_eq!(gid, 4242);
    }

    #[test]
    fn resolve_user_unknown_name_errors() {
        assert!(resolve_user("no-such-user-xyz").is_err());
    }

    #[test]
    fn drop_privileges_ok_for_resolvable_user() {
        // Non-root: skips and keeps the current user. Root: actually drops.
        // Either way a resolvable user must not error.
        assert!(drop_privileges("nobody", None).is_ok());
    }

    #[test]
    fn split_log_line_maps_levels_to_priorities() {
        let p = |line: &str| split_log_line(line).0;
        assert_eq!(p("[t] ERROR boom\n"), libc::LOG_ERR);
        assert_eq!(p("[t] WARN slow\n"), libc::LOG_WARNING);
        assert_eq!(p("[t] INFO hi\n"), libc::LOG_INFO);
        assert_eq!(p("[t] DEBUG d\n"), libc::LOG_DEBUG);
        assert_eq!(p("[t] TRACE d\n"), libc::LOG_DEBUG);
        // Unrecognised level falls back to LOG_INFO.
        assert_eq!(p("[t] BOGUS ?\n"), libc::LOG_INFO);
    }

    #[test]
    fn split_log_line_extracts_message_body() {
        // The timestamp and level are stripped; only the message body remains
        // (syslog carries the level in its priority and its own timestamp).
        let (prio, msg) = split_log_line("[2026-06-11 12:00:00] INFO listening on 1.2.3.4:5060\n");
        assert_eq!(prio, libc::LOG_INFO);
        assert_eq!(msg, "listening on 1.2.3.4:5060");
    }

    #[test]
    fn pidfile_guard_removes_the_file_on_drop() {
        let path = std::env::temp_dir().join("sippr-pidfile-guard-test.pid");
        std::fs::write(&path, "4321\n").unwrap();
        assert!(path.exists());
        drop(PidFileGuard(path.clone()));
        assert!(!path.exists(), "guard should have removed the pidfile");
    }

    #[test]
    fn syslog_writer_accepts_records() {
        let mut w = SyslogWriter;
        // A normal record: write() returns the byte count and does not panic.
        let line = b"[t] INFO hello\n";
        assert_eq!(w.write(line).unwrap(), line.len());
        // A record with an embedded NUL takes the CString fallback path.
        w.write_all(b"[t] INFO has\x00nul\n").unwrap();
        // Empty and malformed input are tolerated.
        w.write_all(b"").unwrap();
        w.write_all(b"no timestamp or level here\n").unwrap();
        w.flush().unwrap();
    }
}
