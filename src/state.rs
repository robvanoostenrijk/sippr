//! Device registration persistence.
//!
//! Local device registrations are kept in a JSON file so devices registered
//! before a restart are reachable until they re-REGISTER or their expiry
//! passes. Expiry is tracked in memory on the monotonic clock
//! (`Instant`), so a wall-clock step (e.g. NTP setting the clock of an
//! RTC-less box at boot) neither expires nor resurrects bindings; the
//! wall-clock form is only used in the file. Writes are atomic
//! (tmp + sync_all + rename) and debounced (1 s) by the engine via the
//! `dirty` flag, with the file I/O done on a blocking thread.

use std::{
    collections::HashMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::config::DEFAULT_REGISTRATION_EXPIRES;

/// A persisted device registration, keyed by device user name.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Registration {
    /// The configured device user name it authenticated as.
    #[serde(alias = "aor")]
    pub device: String,
    /// Contact URI as written by the device: the Request-URI of calls to it.
    pub contact_uri: String,
    /// Observed source `ip:port` (the rport truth): where requests to the
    /// device are sent, and how its requests are recognised.
    pub contact_observed: String,
    /// Expiry as UNIX seconds: the persisted form, refreshed on save.
    pub expires_at: u64,
    /// Granted registration lifetime in seconds; caps the restored expiry
    /// when the wall clock at load time cannot be trusted.
    #[serde(default)]
    pub expires: u32,
    /// Last seen User-Agent, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// Monotonic expiry: the in-memory truth.
    #[serde(skip, default = "Instant::now")]
    pub deadline: Instant,
}

impl Registration {
    pub fn is_expired(&self, now: Instant) -> bool {
        now >= self.deadline
    }

    /// (Re)start the binding's lifetime at `secs` from now.
    pub fn set_expiry(&mut self, secs: u32) {
        self.expires = secs;
        self.deadline = Instant::now() + Duration::from_secs(u64::from(secs));
        self.expires_at = wall_now() + u64::from(secs);
    }

    /// Restore `deadline` from the persisted wall-clock expiry, capped at the
    /// granted lifetime so a clock that is far behind cannot stretch it.
    fn restore_deadline(&mut self, now: Instant, wall: u64) {
        let cap = match self.expires {
            0 => DEFAULT_REGISTRATION_EXPIRES,
            e => e,
        };
        let left = self.expires_at.saturating_sub(wall).min(u64::from(cap));
        self.deadline = now + Duration::from_secs(left);
    }
}

/// In-memory registration store with JSON file persistence.
#[derive(Debug, Default)]
pub struct State {
    path: PathBuf,
    registrations: HashMap<String, Registration>,
    dirty: bool,
}

fn read_file(path: &Path) -> Result<Option<HashMap<String, Registration>>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let mut regs: HashMap<String, Registration> = serde_json::from_str(&text)
        .with_context(|| format!("parsing state file {}", path.display()))?;
    let (now, wall) = (Instant::now(), wall_now());
    for r in regs.values_mut() {
        r.restore_deadline(now, wall);
    }
    Ok(Some(regs))
}

/// Atomic write: a `NamedTempFile` in the same directory, `sync_all`, then
/// `persist` over `path`. Blocking — run it off the async workers.
pub fn write_atomic(path: &Path, text: &str) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = NamedTempFile::new_in(dir)
        .with_context(|| format!("creating temp state file in {}", dir.display()))?;
    tmp.write_all(text.as_bytes())
        .and_then(|_| tmp.write_all(b"\n"))
        .and_then(|_| tmp.as_file().sync_all())
        .with_context(|| format!("writing temp state file in {}", dir.display()))?;
    tmp.persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("persisting state into {}", path.display()))?;
    Ok(())
}

impl State {
    /// Load state from `path`; a missing file yields an empty state.
    pub fn load(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let registrations = read_file(&path)?.unwrap_or_default();
        Ok(Self {
            path,
            registrations,
            dirty: false,
        })
    }

    /// Serialise the table (refreshing each wall-clock expiry from its
    /// monotonic deadline) and clear `dirty`. The caller writes the returned
    /// text with [`write_atomic`] off the event loop, calling
    /// [`State::mark_dirty`] if that fails.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn snapshot_if_dirty(&mut self) -> Result<Option<String>> {
        if !self.dirty {
            return Ok(None);
        }
        let (now, wall) = (Instant::now(), wall_now());
        for r in self.registrations.values_mut() {
            r.expires_at = wall + r.deadline.saturating_duration_since(now).as_secs();
        }
        let text = serde_json::to_string_pretty(&self.registrations)?;
        self.dirty = false;
        Ok(Some(text))
    }

    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    /// Synchronous save (shutdown path).
    pub fn save(&mut self) -> Result<()> {
        self.dirty = true;
        if let Some(text) = self.snapshot_if_dirty()? {
            if let Err(e) = write_atomic(&self.path, &text) {
                self.dirty = true;
                return Err(e);
            }
        }
        Ok(())
    }

    pub fn upsert(&mut self, reg: Registration) {
        self.registrations.insert(reg.device.clone(), reg);
        self.dirty = true;
    }

    /// Drop registrations `keep` rejects (e.g. devices no longer configured).
    pub fn retain(&mut self, keep: impl Fn(&Registration) -> bool) {
        let before = self.registrations.len();
        self.registrations.retain(|_, r| keep(r));
        if self.registrations.len() != before {
            self.dirty = true;
        }
    }

    pub fn remove(&mut self, aor: &str) -> bool {
        let removed = self.registrations.remove(aor).is_some();
        if removed {
            self.dirty = true;
        }
        removed
    }

    pub fn get(&self, device: &str) -> Option<&Registration> {
        self.registrations.get(device)
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.registrations.is_empty()
    }

    #[cfg(test)]
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Registrations that have not expired yet at `now`.
    pub fn active(&self, now: Instant) -> impl Iterator<Item = &Registration> {
        self.registrations
            .values()
            .filter(move |r| !r.is_expired(now))
    }

    pub fn len(&self) -> usize {
        self.registrations.len()
    }
}

/// Wall-clock UNIX seconds (persisted form only; 0 if the clock is pre-epoch).
fn wall_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("sippr-test-{}-{name}.json", std::process::id()));
        p
    }

    fn sample() -> Registration {
        let mut r = Registration {
            device: "alice".into(),
            contact_uri: "sip:alice@10.0.0.10:5070".into(),
            contact_observed: "10.0.0.10:5070".into(),
            expires_at: 0,
            expires: 0,
            user_agent: Some("Grandstream HT813".into()),
            deadline: Instant::now(),
        };
        r.set_expiry(3600);
        r
    }

    #[test]
    fn save_load_roundtrip_and_dirty_flag() {
        let path = temp_state("roundtrip");
        let _ = fs::remove_file(&path);
        let mut state = State::load(&path).unwrap();
        assert!(state.is_empty());
        assert!(!state.is_dirty());
        assert!(state.snapshot_if_dirty().unwrap().is_none());

        state.upsert(sample());
        assert!(state.is_dirty());
        state.save().unwrap();
        assert!(!state.is_dirty());

        let reloaded = State::load(&path).unwrap();
        assert_eq!(reloaded.len(), 1);
        let r = reloaded.get("alice").unwrap();
        assert_eq!(r.contact_uri, sample().contact_uri);
        assert_eq!(r.expires, 3600);
        assert!(!r.is_expired(Instant::now()));
        fs::remove_file(&path).ok();
    }

    #[test]
    fn missing_file_is_empty_state() {
        let path = temp_state("missing");
        let _ = fs::remove_file(&path);
        let state = State::load(&path).unwrap();
        assert!(state.is_empty());
    }

    #[test]
    fn expiry_filters_active() {
        let path = temp_state("expiry");
        let mut state = State::load(&path).unwrap();
        let mut expired = sample();
        expired.device = "bob".into();
        expired.set_expiry(0);
        state.upsert(sample());
        state.upsert(expired);
        assert_eq!(state.active(Instant::now()).count(), 1);
        assert!(state.remove("bob"));
        assert!(!state.remove("nobody"));
        fs::remove_file(&path).ok();
    }

    #[test]
    fn restore_caps_expiry_at_granted_lifetime() {
        // Persisted against a correct clock, loaded with the clock at 1970:
        // the remaining time must not exceed the granted lifetime.
        let mut r = sample();
        r.expires_at = 2_000_000_000;
        let now = Instant::now();
        r.restore_deadline(now, 0);
        assert_eq!(r.deadline, now + Duration::from_secs(3600));
        // Loaded after expiry: expired immediately.
        r.restore_deadline(now, 2_000_000_001);
        assert!(r.is_expired(now));
    }
}
