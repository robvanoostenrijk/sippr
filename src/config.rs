//! TOML configuration schema, defaults and validation.
//!
//! See README.md for the documented `sippr.toml` layout.

use std::{
    fs,
    net::{IpAddr, SocketAddr},
    path::Path,
};

use anyhow::{bail, Context, Result};
use serde::{de::Error as _, Deserialize, Deserializer};

use crate::net::cidr::Cidr;

pub const DEFAULT_SIP_PORT: u16 = 5060;
pub const DEFAULT_RTP_PORT_RANGE: (u16, u16) = (7070, 7089);
pub const DEFAULT_REGISTRATION_EXPIRES: u32 = 3600;
pub const DEFAULT_STATE_FILE: &str = "registrations.json";

/// A DSCP code point (0..=63), checked when the config is parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dscp(u8);

impl Dscp {
    /// The `IP_TOS` byte: DSCP in the upper six bits.
    pub fn tos(self) -> u32 {
        u32::from(self.0) << 2
    }
}

impl std::fmt::Display for Dscp {
    /// `24 (tos 0x60)`: the code point and the `IP_TOS` byte it sets.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (tos {:#04x})", self.0, self.tos())
    }
}

impl<'de> Deserialize<'de> for Dscp {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match u8::deserialize(d)? {
            v @ 0..=63 => Ok(Dscp(v)),
            v => Err(D::Error::custom(format!("DSCP {v} out of range (0..=63)"))),
        }
    }
}

/// One SIP listen endpoint. The listen *address* is not configured: it is
/// resolved at runtime from the interface identifier via getifaddrs()
/// (see `net::socket`).
#[derive(Debug, Clone, Deserialize)]
pub struct InterfaceEndpoint {
    /// Interface name, e.g. `igb0`.
    pub interface: String,
    #[serde(default = "default_sip_port")]
    pub port: u16,
}

fn default_sip_port() -> u16 {
    DEFAULT_SIP_PORT
}

#[derive(Debug, Clone, Deserialize)]
pub struct ListenConfig {
    pub public: InterfaceEndpoint,
    pub private: InterfaceEndpoint,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SipConfig {
    pub listen: ListenConfig,
    /// IP_TOS DSCP value (0..=63); applied as `dscp << 2`.
    #[serde(default)]
    pub dscp: Option<Dscp>,
    /// Public IP to advertise behind NAT; when unset, learned from the SBC's
    /// `received`/`rport` on REGISTER replies.
    #[serde(default)]
    pub public_ip: Option<IpAddr>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RtpConfig {
    /// Inclusive UDP port range for the RTP relay, default 7070..=7089. Each
    /// call takes an even RTP port and the RTCP port above it.
    pub port_range: (u16, u16),
    pub dscp: Option<Dscp>,
}

impl Default for RtpConfig {
    fn default() -> Self {
        Self {
            port_range: DEFAULT_RTP_PORT_RANGE,
            dscp: None,
        }
    }
}

/// CIDR list field: empty means "allow any".
fn de_cidr_list<'de, D>(d: D) -> Result<Vec<Cidr>, D::Error>
where
    D: Deserializer<'de>,
{
    let items = Vec::<String>::deserialize(d)?;
    items
        .iter()
        .map(|s| s.parse::<Cidr>().map_err(D::Error::custom))
        .collect()
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct InterfacesConfig {
    /// CIDRs allowed on the public interface; empty = any.
    #[serde(default, deserialize_with = "de_cidr_list")]
    pub public_allowed_cidrs: Vec<Cidr>,
    /// CIDRs allowed on the private interface; empty = any.
    #[serde(default, deserialize_with = "de_cidr_list")]
    pub private_allowed_cidrs: Vec<Cidr>,
}

/// The SIP trunk sippr registers with the provider's SBC.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrunkConfig {
    /// `host:port` of the SBC; a DNS name is resolved to all its addresses
    /// and failed over across.
    pub proxy: String,
    /// SIP domain / registrar (`ims.example.net`).
    pub domain: String,
    /// The trunk's user part (`+15550100100`): AOR and caller ID.
    pub username: String,
    /// Digest user name, when it differs from `username`.
    #[serde(default)]
    pub auth_username: Option<String>,
    pub password: String,
    /// Requested registration lifetime, seconds.
    #[serde(default = "default_trunk_expires")]
    pub expires: u32,
    /// User-Agent presented to the SBC.
    #[serde(default)]
    pub user_agent: Option<String>,
}

fn default_trunk_expires() -> u32 {
    DEFAULT_REGISTRATION_EXPIRES
}

impl TrunkConfig {
    pub fn auth_user(&self) -> &str {
        self.auth_username.as_deref().unwrap_or(&self.username)
    }

    /// The trunk's address-of-record, `sip:user@domain`.
    pub fn aor(&self) -> String {
        format!("sip:{}@{}", self.username, self.domain)
    }
}

/// A local device allowed to register on the private interface.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceConfig {
    pub username: String,
    pub password: String,
}

/// Local registrar settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegistrarConfig {
    /// Digest realm presented to devices.
    pub realm: String,
    /// Upper bound on a device registration's lifetime, seconds.
    pub max_expires: u32,
    /// Device registration state file; relative paths resolve against the
    /// config file.
    pub state_file: String,
}

impl Default for RegistrarConfig {
    fn default() -> Self {
        Self {
            realm: "sippr".to_string(),
            max_expires: DEFAULT_REGISTRATION_EXPIRES,
            state_file: DEFAULT_STATE_FILE.to_string(),
        }
    }
}

/// A `host:port` with a non-empty host and non-zero port (IP or DNS name).
fn validate_hostport(what: &str, hp: &str) -> Result<()> {
    if hp.parse::<SocketAddr>().is_ok() {
        return Ok(());
    }
    let Some((host, port_s)) = hp.rsplit_once(':') else {
        bail!("invalid {what} {hp:?} (expected host:port)");
    };
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        bail!("invalid {what} host in {hp:?}");
    }
    match port_s.parse::<u16>() {
        Ok(p) if p != 0 => Ok(()),
        _ => bail!("invalid {what} port in {hp:?}"),
    }
}

/// Startup privilege drop (see `drop_privileges` in `main.rs`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct PrivilegesConfig {
    /// User to drop to when running as root: a user name (`"nobody"`) or a
    /// numeric uid (`"65534"`). A non-root process keeps its current user.
    pub user: String,
}

impl Default for PrivilegesConfig {
    fn default() -> Self {
        Self {
            user: "nobody".to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub sip: SipConfig,
    #[serde(default)]
    pub rtp: RtpConfig,
    pub trunk: TrunkConfig,
    #[serde(default)]
    pub registrar: RegistrarConfig,
    /// Local devices; each registers with its own credentials.
    #[serde(default)]
    pub devices: Vec<DeviceConfig>,
    #[serde(default)]
    pub interfaces: InterfacesConfig,
    #[serde(default)]
    pub privileges: PrivilegesConfig,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let de = toml::Deserializer::parse(&text)
            .with_context(|| format!("parsing {}", path.display()))?;
        let cfg: Config = serde_ignored::deserialize(de, |ignored| {
            log::warn!("unknown config key in {}: {ignored}", path.display());
        })
        .with_context(|| format!("parsing {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Public and private share one interface and port (one socket).
    pub fn single_interface(&self) -> bool {
        let (p, q) = (&self.sip.listen.public, &self.sip.listen.private);
        p.interface == q.interface && p.port == q.port
    }

    pub fn validate(&self) -> Result<()> {
        let (lo, hi) = self.rtp.port_range;
        if lo == 0 || crate::rtp::PortPool::capacity((lo, hi)) == 0 {
            bail!("rtp.port_range {lo}..{hi} holds no even RTP/RTCP port pair");
        }
        for (name, ep) in [
            ("sip.listen.public", &self.sip.listen.public),
            ("sip.listen.private", &self.sip.listen.private),
        ] {
            if ep.interface.trim().is_empty() {
                bail!("{name}.interface is empty");
            }
        }
        if self.single_interface() && self.interfaces.private_allowed_cidrs.is_empty() {
            bail!(
                "sip.listen.public and sip.listen.private are the same interface and port: \
                 set interfaces.private_allowed_cidrs to the devices' networks"
            );
        }
        validate_hostport("trunk.proxy", &self.trunk.proxy)?;
        for (name, v) in [
            ("trunk.domain", &self.trunk.domain),
            ("trunk.username", &self.trunk.username),
            ("trunk.password", &self.trunk.password),
        ] {
            if v.trim().is_empty() {
                bail!("{name} is empty");
            }
        }
        if self.trunk.expires < 60 {
            bail!("trunk.expires must be at least 60 s");
        }
        if self.devices.is_empty() {
            log::warn!("no [[devices]] configured: no local device can register");
        }
        let mut seen = std::collections::BTreeSet::new();
        for d in &self.devices {
            if d.username.trim().is_empty() || d.password.is_empty() {
                bail!("a [[devices]] entry has an empty username or password");
            }
            if !seen.insert(d.username.as_str()) {
                bail!("duplicate device username {:?}", d.username);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
        [sip.listen.public]
        interface = "igb0"
        [sip.listen.private]
        interface = "igb1"
        [trunk]
        proxy = "sbc.example.net:5060"
        domain = "example.net"
        username = "+41441234567"
        password = "pw"
    "#;

    fn parse(extra: &str) -> Result<Config> {
        let cfg: Config = toml::from_str(&format!("{MINIMAL}\n{extra}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    #[test]
    fn minimal_config_gets_defaults() {
        let cfg = parse("").unwrap();
        assert_eq!(cfg.sip.listen.public.port, 5060);
        assert_eq!(cfg.rtp.port_range, (7070, 7089));
        assert_eq!(cfg.trunk.expires, 3600);
        assert_eq!(cfg.trunk.auth_user(), "+41441234567");
        assert_eq!(cfg.trunk.aor(), "sip:+41441234567@example.net");
        assert_eq!(cfg.registrar.realm, "sippr");
        assert_eq!(cfg.registrar.state_file, "registrations.json");
        assert!(cfg.devices.is_empty());
    }

    #[test]
    fn devices_parse_and_must_be_unique() {
        let cfg = parse(
            "[[devices]]\nusername = \"a\"\npassword = \"1\"\n[[devices]]\nusername = \"b\"\npassword = \"2\"",
        )
        .unwrap();
        assert_eq!(cfg.devices.len(), 2);
        assert!(parse("[[devices]]\nusername = \"a\"\npassword = \"1\"\n[[devices]]\nusername = \"a\"\npassword = \"2\"").is_err());
        assert!(parse("[[devices]]\nusername = \"a\"\npassword = \"\"").is_err());
    }

    #[test]
    fn rejects_bad_trunk() {
        let bad = |proxy: &str| {
            let text = MINIMAL.replace("sbc.example.net:5060", proxy);
            let cfg: Config = toml::from_str(&text).unwrap();
            cfg.validate().is_err()
        };
        assert!(bad("not-an-address"));
        assert!(bad("host:0"));
        assert!(!bad("203.0.113.10:5060"));
        let empty_pw = MINIMAL.replace("password = \"pw\"", "password = \"\"");
        assert!(toml::from_str::<Config>(&empty_pw)
            .unwrap()
            .validate()
            .is_err());
    }

    #[test]
    fn single_interface_needs_private_cidrs() {
        let one = MINIMAL.replace("interface = \"igb1\"", "interface = \"igb0\"");
        let cfg: Config = toml::from_str(&one).unwrap();
        assert!(cfg.single_interface());
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("private_allowed_cidrs"), "{err}");
        let ok = format!("{one}\n[interfaces]\nprivate_allowed_cidrs = [\"192.168.1.0/24\"]");
        toml::from_str::<Config>(&ok).unwrap().validate().unwrap();
    }

    #[test]
    fn rejects_empty_rtp_range() {
        assert!(parse("[rtp]\nport_range = [7089, 7070]").is_err());
    }

    #[test]
    fn dscp_displays_code_point_and_tos() {
        let cfg = parse("[sip]\ndscp = 24").unwrap();
        assert_eq!(cfg.sip.dscp.unwrap().to_string(), "24 (tos 0x60)");
        let cfg = parse("[sip]\npublic_ip = \"10.145.77.41\"").unwrap();
        assert_eq!(
            cfg.sip.public_ip,
            Some("10.145.77.41".parse().unwrap())
        );
    }

    #[test]
    fn rejects_out_of_range_dscp() {
        let err = parse("[rtp]\ndscp = 64").unwrap_err().to_string();
        assert!(err.contains("DSCP 64 out of range"), "{err}");
    }

    #[test]
    fn loads_example_file_from_repo() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("sippr.toml");
        Config::load(&path).unwrap();
    }
}
