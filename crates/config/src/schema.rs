use std::net::SocketAddr;

use pacod_gate_resolver::endpoint::Endpoint;
use serde::{Deserialize, Serialize};

use crate::{MAX_CONFIG, Problem, contains_secret};

/// The whole file. Unknown entries are errors, so that a typing mistake is noticed.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// The DNS server.
    pub server: Server,
    /// Encrypted DNS for clients.
    pub encrypted: Encrypted,
    /// Where names are looked up.
    pub upstream: Vec<Upstream>,
    /// Client groups. The group `default` always exists.
    pub group: Vec<Group>,
    /// Protection against harmful answers.
    pub protection: Protection,
    /// What counts as suspicious.
    pub detection: Detection,
    /// Rules for a firewall against other DNS servers.
    pub bypass: crate::Bypass,
    /// The query log.
    pub log: Log,
    /// The overview of the devices in the network.
    pub devices: Devices,
    /// When lists are loaded.
    pub updates: Updates,
    /// Subscribed lists.
    pub list: Vec<List>,
    /// Own rules.
    pub rule: Vec<Rule>,
    /// Local zones.
    pub zone: Vec<Zone>,
    /// Own records.
    pub record: Vec<Record>,
    /// Redirections by domain.
    pub redirect: Vec<Redirect>,
    /// The URL gateway.
    pub gateway: Option<crate::Gateway>,
    /// Rules for addresses, which the gateway carries out.
    pub url_rule: Vec<crate::UrlRule>,
    /// The DHCP server, one entry for each interface.
    pub dhcp: Vec<crate::Dhcp>,
    /// Who is told about problems.
    pub receiver: Vec<Receiver>,
    /// Single sign-on.
    pub oidc: Option<Oidc>,
    /// Whether others may follow this instance.
    pub bundle: crate::Bundle,
    /// The instance that this one follows.
    pub follow: Option<crate::Follow>,
}

/// `[server]`
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Server {
    /// Addresses with ports to listen on.
    pub listen: Vec<SocketAddr>,
    /// Addresses with ports for the API over HTTPS. Without an entry, only the command line on this
    /// machine can use it.
    pub api: Vec<SocketAddr>,
    /// Names under which people reach it. Its address always works.
    pub api_names: Vec<String>,
    /// Networks that may ask. Without an entry: all private networks.
    pub clients: Vec<String>,
    /// The answer to blocked queries.
    pub block_answer: String,
    /// The addresses for `block_answer = "address"` and `"address-v4"`.
    pub block_address: Vec<std::net::IpAddr>,
    /// Memory for stored answers in megabytes.
    pub cache_mb: u32,
    /// Queries per second for each client and thread; 0 is no limit.
    pub rate: u32,
    /// Threads; 0 chooses by the number of processor cores.
    pub workers: u32,
    /// Whether the signatures of answers are checked.
    pub dnssec: bool,
    /// Other trust anchors than the keys of the root zone, as DS or DNSKEY records.
    pub trust_anchors: Vec<String>,
    /// Names, with everything below, that a device with a wrong clock may look up.
    pub time_servers: Vec<String>,
}

impl Default for Server {
    fn default() -> Server {
        Server {
            listen: vec![([0, 0, 0, 0], 53).into(), ([0u16; 8], 53).into()],
            api: Vec::new(),
            api_names: Vec::new(),
            clients: Vec::new(),
            block_answer: "null".into(),
            block_address: Vec::new(),
            cache_mb: 4,
            rate: 1000,
            workers: 0,
            dnssec: true,
            trust_anchors: Vec::new(),
            time_servers: vec!["pool.ntp.org".into(), "ntp.ubuntu.com".into()],
        }
    }
}

/// `[encrypted]`: DNS over TLS, HTTPS and QUIC for clients. Certificate and key are files in the
/// directory `tls`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Encrypted {
    /// Addresses with ports for DNS over TLS, usually port 853.
    pub tls: Vec<SocketAddr>,
    /// For DNS over HTTPS, usually port 443. The path is `/dns-query`.
    pub https: Vec<SocketAddr>,
    /// For DNS over QUIC, usually port 853.
    pub quic: Vec<SocketAddr>,
    /// The name in the certificate.
    pub name: Option<String>,
    /// Tells clients that ask this server without encryption about the encrypted addresses.
    pub announce: bool,
}

impl Default for Encrypted {
    fn default() -> Encrypted {
        Encrypted { tls: Vec::new(), https: Vec::new(), quic: Vec::new(), name: None, announce: true }
    }
}

impl Encrypted {
    /// Whether anything of it is used.
    pub fn is_used(&self) -> bool {
        !(self.tls.is_empty() && self.https.is_empty() && self.quic.is_empty())
    }
}

/// `[protection]`
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Protection {
    /// Refuses private addresses in answers of public servers.
    pub rebinding: bool,
    /// Names, with everything below, that may lead to private addresses.
    pub private_names: Vec<String>,
    /// Networks whose addresses are refused in every answer of public servers.
    pub block_networks: Vec<String>,
    /// Tells Firefox not to use another DNS server without being told to.
    pub firefox_canary: bool,
    /// Tells Apple devices that iCloud Private Relay is not available here.
    pub private_relay: bool,
}

impl Default for Protection {
    fn default() -> Protection {
        Protection {
            rebinding: true,
            private_names: Vec::new(),
            block_networks: Vec::new(),
            firefox_canary: true,
            private_relay: true,
        }
    }
}

/// `[detection]`: suspicious queries, found in the query log.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Detection {
    /// Clients that send data through DNS.
    pub tunnels: bool,
    /// Clients that look for domains which a program has invented.
    pub generated: bool,
    /// Names, with everything below, that are never suspicious.
    pub ignore: Vec<String>,
}

impl Default for Detection {
    fn default() -> Detection {
        Detection { tunnels: true, generated: true, ignore: Vec::new() }
    }
}

impl Detection {
    /// The names that are never suspicious.
    pub fn names(&self) -> Vec<pacod_gate_wire::Name> {
        self.ignore.iter().filter_map(|text| crate::text::name(text).ok()).collect()
    }
}

/// `[log]`
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Log {
    /// `full`, `no-domains`, `no-clients`, `anonymous`, `counters` or `off`.
    pub level: String,
    /// How long files are kept.
    pub days: u32,
    /// Most space for all files, in megabytes.
    pub max_mb: u32,
}

impl Default for Log {
    fn default() -> Log {
        Log { level: "full".into(), days: 7, max_mb: 500 }
    }
}

/// `[devices]`: the overview of the devices in the network, made from the query log.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Devices {
    /// How long a device or an address stays after its last query; 0 keeps no overview.
    pub days: u32,
}

impl Default for Devices {
    fn default() -> Devices {
        Devices { days: 30 }
    }
}

/// `[updates]`
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Updates {
    /// `Sun 03:00`, `daily 03:00` or `off`, in local time.
    pub lists: String,
    /// The file with the certificate authorities that list providers may use. Without it: the one of
    /// the system.
    pub ca_file: Option<std::path::PathBuf>,
    /// Names that no list can block, as in a rule. Providers of lists are protected anyway.
    pub protected: Vec<String>,
}

impl Default for Updates {
    fn default() -> Updates {
        Updates { lists: "Sun 03:00".into(), ca_file: None, protected: Vec::new() }
    }
}

/// `[[upstream]]`
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    /// For example `tls://9.9.9.9`, `https://9.9.9.9/dns-query`, `quic://9.9.9.9` or `udp://9.9.9.9`.
    pub url: String,
    /// The name in the certificate of an encrypted server; without it, the address must be there.
    pub name: Option<String>,
    /// The certificate authorities of an own server, as PEM text. They replace those of the system.
    pub ca: Option<String>,
}

impl Upstream {
    /// How the server is reached.
    pub fn endpoint(&self) -> Result<Endpoint, &'static str> {
        Endpoint::parse(&self.url, self.name.as_deref(), self.ca.as_deref())
    }
}

/// `[[group]]`
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    /// Its name.
    pub name: String,
    /// Networks, `mac:<address>`, `host:<name>` or `if:<interface>`.
    #[serde(default)]
    pub clients: Vec<String>,
    /// Names of lists.
    #[serde(default)]
    pub lists: Vec<String>,
    /// `allow`, or `block` for a strict group.
    pub default: Option<String>,
    /// An answer other than that of the server.
    pub block_answer: Option<String>,
    /// Filtered search at Google, Bing and DuckDuckGo.
    #[serde(default)]
    pub safe_search: bool,
    /// `strict` or `moderate`.
    pub youtube: Option<String>,
    /// These devices trust the own certificate authority, so the gateway may look at addresses.
    #[serde(default)]
    pub url_inspection: bool,
}

/// `[[list]]`
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct List {
    /// Its name.
    pub name: String,
    /// Where it is loaded from.
    pub url: String,
    /// `block` or `allow`.
    pub action: String,
    /// The provider is in the own network. Otherwise such an address is refused.
    #[serde(default)]
    pub private: bool,
    /// `notice`, `warning` or `error`: also tells the receivers when a client asks for a name on it.
    pub alert: Option<String>,
}

/// `[[rule]]`
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// `name`, `||name^` for the name with all names below it, or `/regular expression/`.
    #[serde(rename = "match")]
    pub matches: String,
    /// Query types; only with a regular expression.
    #[serde(default)]
    pub types: Vec<String>,
    /// Applies to everything that does not match; only with a regular expression.
    #[serde(default)]
    pub invert: bool,
    /// `allow` or `block`.
    pub action: String,
    /// An answer other than that of the group, or an address.
    pub answer: Option<String>,
    /// Names of groups. Without it: all.
    pub groups: Option<Vec<String>>,
}

/// `[[zone]]`
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Zone {
    /// Its name.
    pub name: String,
    /// Networks whose reverse names belong to it.
    #[serde(default)]
    pub reverse: Vec<String>,
    /// Names of the groups that see it. Without it: all.
    pub groups: Option<Vec<String>>,
    /// What the others get: `nxdomain` or `public`.
    pub hidden: Option<String>,
    /// The server that knows it.
    pub forward: Option<String>,
    /// Devices with an address from the DHCP server have their names here. Only in one zone.
    #[serde(default)]
    pub dhcp: bool,
}

/// `[[record]]`
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// The complete name.
    pub name: String,
    /// The type.
    #[serde(rename = "type")]
    pub rtype: String,
    /// The data, as in a zone file.
    pub data: String,
    /// The lifetime in seconds.
    #[serde(default = "lifetime")]
    pub ttl: u32,
}

fn lifetime() -> u32 {
    300
}

/// `[[redirect]]`
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redirect {
    /// `name`, or `||name^` for the name with all names below it.
    #[serde(rename = "match")]
    pub matches: String,
    /// A name, an address, or an IPv4 and an IPv6 address with a space between them.
    pub to: String,
    /// Names of groups. Without it: all.
    pub groups: Option<Vec<String>>,
}

/// `[oidc]`: single sign-on. Local users can log in without it at any time.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Oidc {
    /// The address of the provider, exactly as the provider writes it.
    pub issuer: String,
    /// The name of this gateway at the provider.
    pub client_id: String,
    /// A file with the secret of this gateway at the provider, if it has one.
    pub secret_file: Option<std::path::PathBuf>,
    /// The value in `acr` or `amr` with which the provider confirms a second factor, or
    /// [`Oidc::TRUSTED`]. Without default, because nobody shall lose the second factor unnoticed.
    pub second_factor: String,
    /// The certificate authorities of the provider, as PEM text. They replace those of the system.
    pub ca: Option<String>,
    /// The provider is in the own network. Otherwise such an address is refused.
    #[serde(default)]
    pub private: bool,
}

impl Oidc {
    /// The provider asks for a second factor, but does not say so.
    pub const TRUSTED: &'static str = "trust-provider";
}

/// `[[receiver]]`: a syslog server or a webhook.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Receiver {
    /// Its name in messages.
    pub name: String,
    /// `udp://`, `tcp://` or `tls://` with host and port for syslog, `https://` for a webhook.
    pub url: Option<String>,
    /// A file with the address of a webhook, because such an address often is a secret.
    pub url_file: Option<std::path::PathBuf>,
    /// A file with the token that a webhook asks for.
    pub token_file: Option<std::path::PathBuf>,
    /// The certificate authorities of the receiver, as PEM text. They replace those of the system.
    pub ca: Option<String>,
    /// The receiver is in the own network. Otherwise such an address is refused.
    #[serde(default)]
    pub private: bool,
    /// The least important messages it gets: `notice`, `warning` (default) or `error`.
    pub level: Option<String>,
    /// It also gets the query log; only syslog.
    #[serde(default)]
    pub queries: bool,
    /// It also gets the audit log, without the differences. So nobody can remove an entry unnoticed.
    #[serde(default)]
    pub audit: bool,
}

impl Config {
    /// Reads a file and checks everything that can be checked without the lists.
    pub fn parse(text: &str) -> Result<Config, Problem> {
        if text.len() > MAX_CONFIG {
            return Err(Problem::new("", "the file is larger than 4 MB"));
        }
        if let Some(line) = contains_secret(text) {
            let what = "this looks like a password or a private key; secrets belong into separate files";
            return Err(Problem::new(format!("line {line}"), what));
        }
        let config: Config = toml::from_str(text).map_err(|error| {
            // The text form of the error would quote the line.
            let at = error.span().map_or(0, |span| span.start).min(text.len());
            let line = text.as_bytes()[..at].iter().filter(|byte| **byte == b'\n').count() + 1;
            Problem::new(format!("line {line}"), error.message())
        })?;
        config.compiler()?;
        config.settings()?;
        config.schedule()?;
        config.protected()?;
        config.receivers()?;
        config.firewall()?;
        config.detection()?;
        config.dhcp()?;
        config.url_rules()?;
        config.gateway()?;
        config.instance()?;
        Ok(config)
    }
}
