//! Messages to the DNS process over its Unix socket: one line of JSON there, one line back.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::answers::Explained;

/// Longest message to the DNS process, in bytes.
pub const MAX_REQUEST: usize = 4096;
/// Longest answer.
const MAX_REPLY: u64 = 1 << 20;
/// Longer than the DNS process waits for other servers.
const WAIT: Duration = Duration::from_secs(30);
/// Longest pause: a week, in minutes.
pub const MAX_PAUSE: u32 = 7 * 24 * 60;

/// What the DNS process can be asked.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "command", rename_all = "lowercase", deny_unknown_fields)]
pub enum Request {
    /// Use this version of the configuration. The answer is [`Activated`].
    Activate {
        /// Its number.
        version: u64,
    },
    /// Stop blocking for some minutes; 0 ends a pause. The answer is the names of the groups.
    Pause {
        /// Without it: all groups except strict ones.
        group: Option<String>,
        /// How long.
        minutes: u32,
    },
    /// The answer is a [`State`].
    State,
    /// The answer is [`Explained`].
    Explain {
        /// The name.
        name: String,
        /// The number of the query type.
        qtype: u16,
        /// Who would ask.
        client: IpAddr,
    },
    /// Write the query log now.
    Flush,
    /// The answer is [`Top`].
    Top {
        /// The number of entries in each list.
        count: usize,
    },
}

impl Request {
    /// Reads a message.
    pub fn parse(line: &[u8]) -> Result<Request, String> {
        if line.len() > MAX_REQUEST {
            return Err("the message is too long".into());
        }
        serde_json::from_slice(line).map_err(|error| error.to_string())
    }
}

/// What the DHCP process can be asked. It cannot be told to do anything: it finds a new version itself.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "command", rename_all = "lowercase", deny_unknown_fields)]
pub enum DhcpRequest {
    /// The answer is a [`DhcpState`].
    State,
    /// The answer is a [`DhcpLeases`].
    Leases,
}

/// How the DHCP process is doing. Contains nothing about devices.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct DhcpState {
    /// The version of the configuration in use.
    pub version: u64,
    /// Seconds since the start.
    pub uptime: u64,
    /// Protections that the system lacks.
    pub unprotected: Vec<String>,
    /// Why no lease can be written, and so no device gets an address.
    pub problem: Option<String>,
    /// The interfaces.
    pub ranges: Vec<RangeState>,
}

/// What the URL gateway can be asked. Like the DHCP process, it cannot be told to do anything.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "command", rename_all = "lowercase", deny_unknown_fields)]
pub enum GatewayRequest {
    /// The answer is a [`GatewayState`].
    State,
}

/// A host whose certificate from the gateway devices do not accept.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct RefusedHost {
    /// Its name.
    pub host: String,
    /// How many connections have failed.
    pub connections: u64,
    /// From how many devices, as far as they are counted.
    pub devices: usize,
}

/// How the URL gateway is doing. Contains nothing about clients.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct GatewayState {
    /// The version of the configuration in use.
    pub version: u64,
    /// Seconds since the start.
    pub uptime: u64,
    /// Protections that the system lacks.
    pub unprotected: Vec<String>,
    /// Why there is no usable certificate, and so nobody is led to the gateway.
    pub problem: Option<String>,
    /// Until when the certificate is valid, in seconds since 1970.
    pub until: Option<i64>,
    /// How many hosts the gateway serves.
    pub hosts: usize,
    /// Hosts with rules that the certificate does not permit.
    pub uncovered: Vec<String>,
    /// Requests since the start, by what happened to them.
    pub requests: BTreeMap<String, u64>,
    /// Connections to servers whose revocation list said nothing.
    #[serde(default)]
    pub unasked: u64,
    /// Hosts whose certificate devices have refused since the start.
    #[serde(default)]
    pub refused: Vec<RefusedHost>,
    /// The certificate that devices must trust, as PEM, and its fingerprint.
    #[serde(default)]
    pub root: Option<(String, String)>,
    /// Why the log of the rules cannot be written.
    #[serde(default)]
    pub log: Option<String>,
}

/// The addresses behind one interface.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct RangeState {
    /// The name of the interface.
    pub interface: String,
    /// Why devices get no answer.
    pub problem: Option<String>,
    /// How many addresses are not available any more, without the fixed ones.
    pub leased: u32,
    /// How many addresses there are for devices without a fixed one.
    pub size: u32,
    /// More new devices came in the last minute than get an address.
    pub limited: bool,
    /// Nobody gets an address yet: first, the network is searched for other DHCP servers.
    #[serde(default)]
    pub waits: bool,
    /// The other DHCP servers.
    #[serde(default)]
    pub others: Vec<std::net::Ipv4Addr>,
    /// What devices are told over IPv6, if they are.
    pub ipv6: Option<RangeIpv6>,
}

/// The settings that devices get over IPv6. They form their addresses themselves.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct RangeIpv6 {
    /// Why devices are told nothing.
    pub problem: Option<String>,
    /// The DNS servers.
    pub dns: Vec<Ipv6Addr>,
    /// The networks from which devices form their addresses, without those that are gone.
    pub prefixes: Vec<Ipv6Addr>,
}

/// The addresses that belong to devices.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct DhcpLeases {
    /// How many there are. At most [`MAX_LEASES`] of them are in the list.
    pub total: usize,
    /// In the order of the addresses.
    pub leases: Vec<DhcpLease>,
}

/// Most entries in one answer.
pub const MAX_LEASES: usize = 4096;

/// An address that belongs to a device.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct DhcpLease {
    /// The network interface of this machine.
    pub interface: String,
    /// The address.
    pub address: std::net::Ipv4Addr,
    /// The MAC address of the device. Missing for a fixed address with an identifier while the device is not
    /// there.
    pub mac: Option<String>,
    /// Its name in the configuration, or what it calls itself.
    pub name: Option<String>,
    /// The configuration has an entry for it.
    pub fixed: bool,
    /// Until when, in seconds since 1970. Missing for a fixed address that the device does not use now.
    pub until: Option<i64>,
}

/// The answer to [`Request::Activate`].
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct Activated {
    /// Settings that are used only after a restart of the DNS process.
    pub restart: Vec<String>,
}

/// How the DNS process is doing. Contains nothing about clients.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct State {
    /// The version of the configuration in use.
    pub version: u64,
    /// Different names in its policy.
    pub names: usize,
    /// Seconds since the start.
    pub uptime: u64,
    /// Queries since the start, by what happened to them.
    pub queries: BTreeMap<String, u64>,
    /// Queries that are missing in the log.
    pub skipped: u64,
    /// The log cannot be written.
    pub failing: bool,
    /// Groups for which nothing is blocked, with the seconds left.
    pub paused: Vec<(String, u64)>,
    /// Settings that are used only after a restart.
    pub restart: Vec<String>,
    /// Protections that the system lacks.
    pub unprotected: Vec<String>,
    /// Whether the signatures of answers are checked.
    pub dnssec: bool,
    /// Answers that were not used because their signatures were wrong or missing.
    pub bogus: u64,
    /// No signature could be verified since the start of the DNS process.
    pub unproven: bool,
    /// Why certificate and key for encrypted DNS could not be used.
    pub certificate: Option<String>,
    /// The upstream servers in order of preference.
    pub upstream: Vec<UpstreamState>,
}

/// How an upstream server is doing.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct UpstreamState {
    /// Its address.
    pub server: String,
    /// Whether it works, as far as anybody knows.
    pub works: bool,
    /// The last problem, also if it is over.
    pub problem: Option<String>,
    /// Seconds since that problem began.
    pub since: Option<u64>,
}

/// The most frequent names and clients since the start of the DNS process.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct Top {
    /// All names.
    pub names: Vec<(String, u64)>,
    /// Blocked names.
    pub blocked: Vec<(String, u64)>,
    /// Clients.
    pub clients: Vec<(String, u64)>,
}

/// Why there is no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkError {
    /// Nobody listens.
    NotRunning,
    /// The other side has refused.
    Refused(String),
    /// The connection failed.
    Broken(String),
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LinkError::NotRunning => f.write_str("the DNS process is not running"),
            LinkError::Refused(what) => write!(f, "the DNS process has refused: {what}"),
            LinkError::Broken(what) => write!(f, "the DNS process does not answer: {what}"),
        }
    }
}

/// The way to the DNS process.
#[derive(Clone, Debug)]
pub struct Link {
    path: PathBuf,
}

impl Link {
    /// Uses the socket at this path.
    pub fn new(path: impl Into<PathBuf>) -> Link {
        Link { path: path.into() }
    }

    /// Asks and waits for the answer.
    pub fn ask<T: DeserializeOwned>(&self, request: &impl Serialize) -> Result<T, LinkError> {
        let broken = |error: io::Error| LinkError::Broken(error.to_string());
        let mut stream = connect(&self.path).map_err(broken)?.ok_or(LinkError::NotRunning)?;
        stream.set_read_timeout(Some(WAIT)).and_then(|()| stream.set_write_timeout(Some(WAIT))).map_err(broken)?;
        let mut line = serde_json::to_vec(request).map_err(|error| broken(error.into()))?;
        line.push(b'\n');
        stream.write_all(&line).map_err(broken)?;
        let mut reply = Vec::new();
        stream.take(MAX_REPLY).read_to_end(&mut reply).map_err(broken)?;
        let reply: Result<T, String> = serde_json::from_slice(&reply).map_err(|error| broken(error.into()))?;
        reply.map_err(LinkError::Refused)
    }

    /// Makes the DNS process use a version. If it is not running, this is no error: it takes the
    /// active version when it starts. Then the answer is `None`.
    pub fn activate(&self, version: u64) -> Result<Option<Activated>, LinkError> {
        match self.ask(&Request::Activate { version }) {
            Ok(activated) => Ok(Some(activated)),
            Err(LinkError::NotRunning) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// How a query is answered.
    pub fn explain(&self, name: String, qtype: u16, client: IpAddr) -> Result<Explained, LinkError> {
        self.ask(&Request::Explain { name, qtype, client })
    }
}

/// Whether a process listens on this socket. If in doubt, yes.
pub fn is_running(path: &Path) -> bool {
    !matches!(connect(path), Ok(None))
}

/// Connects to a socket. `None` if nobody listens there.
pub(crate) fn connect(path: &Path) -> io::Result<Option<UnixStream>> {
    match UnixStream::connect(path) {
        Ok(stream) => Ok(Some(stream)),
        Err(error) if matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Who may use a socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Only the user of the process, and the administrator.
    Owner,
    /// Its group too.
    Group,
}

/// Opens a socket in a directory of its own. Replaces one that a stopped process has left, but not
/// one that is in use.
pub fn listen(path: &Path, access: Access) -> io::Result<UnixListener> {
    let (directory_mode, mode) = match access {
        Access::Owner => (0o700, 0o600),
        Access::Group => (0o750, 0o660),
    };
    let named = |error: io::Error| io::Error::new(error.kind(), format!("{}: {error}", path.display()));
    if let Some(directory) = path.parent() {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().recursive(true).mode(directory_mode).create(directory).map_err(named)?;
        // Whoever made the directory: nobody else may reach the socket, not even for a moment.
        fs::set_permissions(directory, fs::Permissions::from_mode(directory_mode)).map_err(named)?;
    }
    if connect(path).map_err(named)?.is_some() {
        return Err(named(io::Error::new(io::ErrorKind::AddrInUse, "another process is running already")));
    }
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(named(error)),
        _ => {}
    }
    let listener = UnixListener::bind(path).map_err(named)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(named)?;
    Ok(listener)
}
