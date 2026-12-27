//! Rules for a firewall, so that devices cannot use other DNS servers.
//!
//! [`FirewallRules`] is the only thing that gets from the configuration to the program that changes the
//! firewall. It has a fixed form, and every value is checked again there. So whoever controls the
//! configuration can choose interfaces and addresses, but cannot write rules.

use std::fmt::{self, Write};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::text::Network;
use crate::{Config, Problem};

/// Longest text of [`FirewallRules`].
pub const MAX_RULES: usize = 1 << 20;
const MAX_INTERFACES: usize = 64;
const MAX_NETWORKS: usize = 10_000;

/// Public servers for DNS over HTTPS, looked up on 27 December 2026. Some of these addresses also
/// serve web pages about the service. Lists for DNS filters contain the names of many more.
const KNOWN: &[&str] = &[
    // Cloudflare
    "1.1.1.1",
    "1.0.0.1",
    "1.1.1.2",
    "1.0.0.2",
    "1.1.1.3",
    "1.0.0.3",
    "104.16.248.249",
    "104.16.249.249",
    "162.159.61.3",
    "162.159.61.4",
    "172.64.41.3",
    "172.64.41.4",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2606:4700:4700::1112",
    "2606:4700:4700::1002",
    "2606:4700:4700::1113",
    "2606:4700:4700::1003",
    "2606:4700::6810:f8f9",
    "2606:4700::6810:f9f9",
    "2803:f800:53::3",
    "2803:f800:53::4",
    "2a06:98c1:52::3",
    "2a06:98c1:52::4",
    // Google
    "8.8.8.8",
    "8.8.4.4",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    // Quad9
    "9.9.9.9",
    "9.9.9.10",
    "9.9.9.11",
    "9.9.9.12",
    "149.112.112.9",
    "149.112.112.10",
    "149.112.112.11",
    "149.112.112.12",
    "149.112.112.112",
    "2620:fe::fe",
    "2620:fe::9",
    "2620:fe::10",
    "2620:fe::11",
    "2620:fe::12",
    "2620:fe::fe:9",
    "2620:fe::fe:10",
    "2620:fe::fe:11",
    "2620:fe::fe:12",
    // OpenDNS and Cisco
    "208.67.222.222",
    "208.67.220.220",
    "146.112.41.2",
    "146.112.41.3",
    "2620:119:35::35",
    "2620:119:53::53",
    "2620:119:fc::2",
    "2620:119:fc::3",
    // AdGuard
    "94.140.14.14",
    "94.140.15.15",
    "94.140.14.15",
    "94.140.15.16",
    "94.140.14.140",
    "94.140.14.141",
    "2a10:50c0::ad1:ff",
    "2a10:50c0::ad2:ff",
    "2a10:50c0::bad1:ff",
    "2a10:50c0::bad2:ff",
    "2a10:50c0::1:ff",
    "2a10:50c0::2:ff",
    // NextDNS
    "45.90.28.0/24",
    "45.90.30.0/24",
    "2a07:a8c0::/32",
    "2a07:a8c1::/32",
    // Control D
    "76.76.2.0/24",
    "76.76.10.0/24",
    "2606:1a40::/48",
    "2606:1a40:1::/48",
    // CleanBrowsing, Mullvad, DNS.SB, AliDNS, DNSPod
    "185.228.168.10",
    "185.228.168.168",
    "194.242.2.0/24",
    "2a07:e340::/64",
    "185.222.222.222",
    "45.11.45.11",
    "2a09::",
    "2a11::",
    "223.5.5.5",
    "223.6.6.6",
    "2400:3200::1",
    "2400:3200:baba::1",
    "1.12.12.12",
    "120.53.53.53",
];

/// `[bypass]`
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Bypass {
    /// The interfaces to the devices, as the firewall names them. Without one there are no rules.
    pub interfaces: Vec<String>,
    /// Addresses and networks for which nothing applies, neither as sender nor as receiver.
    pub except: Vec<String>,
    /// DNS without encryption to other servers: `redirect` (default), `block` or `off`.
    pub plain: String,
    /// Blocks DNS over TLS and QUIC to other servers.
    pub encrypted: bool,
    /// Blocks HTTPS to well-known servers for DNS over HTTPS.
    pub known_servers: bool,
    /// Further addresses and networks of such servers.
    pub servers: Vec<String>,
}

impl Default for Bypass {
    fn default() -> Bypass {
        Bypass {
            interfaces: Vec::new(),
            except: Vec::new(),
            plain: "redirect".into(),
            encrypted: true,
            known_servers: true,
            servers: Vec::new(),
        }
    }
}

/// What happens to DNS without encryption.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Plain {
    /// This machine answers it.
    Redirect,
    /// It is refused.
    Block,
    /// Nothing.
    Off,
}

/// Everything that the firewall is told, in a fixed form.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRules {
    interfaces: Vec<String>,
    except: Vec<Network>,
    plain: Plain,
    encrypted: bool,
    servers: Vec<Network>,
}

/// How rules are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// For `nft` on this machine.
    Own,
    /// For `nft` on a router.
    Nftables,
    /// A script with `iptables` and `ip6tables` for a router.
    Iptables,
    /// Only the addresses of the servers, one in each line.
    Addresses,
}

/// Whether an interface can have this name.
pub(crate) fn is_interface(name: &str) -> bool {
    let good = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'@');
    // The longest name that Linux allows. A leading - would be an option for a program.
    (1..=15).contains(&name.len()) && name.bytes().all(good) && !name.starts_with(['-', '.'])
}

impl Config {
    /// The rules for the firewall, or `None` if there shall be none.
    pub fn firewall(&self) -> Result<Option<FirewallRules>, Problem> {
        let bypass = &self.bypass;
        let networks = |texts: &[String], place: &str| {
            let network = |text: &String| text.parse().map_err(|what| Problem::new(place, what));
            texts.iter().map(network).collect::<Result<Vec<Network>, _>>()
        };
        let mut servers = networks(&bypass.servers, "bypass.servers")?;
        if bypass.known_servers {
            servers.extend(KNOWN.iter().filter_map(|text| text.parse::<Network>().ok()));
        }
        let plain = match &*bypass.plain {
            "redirect" => Plain::Redirect,
            "block" => Plain::Block,
            "off" => Plain::Off,
            _ => return Err(Problem::new("bypass.plain", "it must be redirect, block or off")),
        };
        let except = networks(&bypass.except, "bypass.except")?;
        let (interfaces, encrypted) = (bypass.interfaces.clone(), bypass.encrypted);
        let rules = FirewallRules { interfaces, except, plain, encrypted, servers };
        rules.check().map_err(|what| Problem::new("bypass", what))?;
        Ok((!rules.interfaces.is_empty()).then_some(rules))
    }

    pub(crate) fn bypass_warnings(&self) -> Vec<Problem> {
        let Ok(Some(rules)) = self.firewall() else { return Vec::new() };
        let what = "a change of these rules counts only after: pacod-gate firewall activate, or on a router with: \
                    pacod-gate firewall show --format nftables";
        let mut warnings = vec![Problem::new("bypass", what)];
        if rules.plain == Plain::Redirect {
            let answers = |v4: bool| {
                let fits = |address: &&std::net::SocketAddr| {
                    let ip = address.ip();
                    address.port() == 53 && !ip.is_loopback() && ip.is_ipv4() == v4
                };
                self.server.listen.iter().any(|address| fits(&address))
            };
            if !(answers(true) && answers(false)) {
                let what = "redirected queries are answered only if server.listen contains an IPv4 and an IPv6 address \
                            of these interfaces with port 53, or 0.0.0.0:53 and [::]:53";
                warnings.push(Problem::new("bypass.plain", what));
            }
            if self.server.clients.is_empty() {
                let what = "devices that ask with a public IPv6 address get no answer; if there are any, enter all \
                            networks of this site in server.clients";
                warnings.push(Problem::new("bypass.plain", what));
            }
        }
        warnings
    }
}

impl FirewallRules {
    /// Checks what another process has written. Nothing in it is trusted.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.interfaces.len() > MAX_INTERFACES || !self.interfaces.iter().all(|name| is_interface(name)) {
            return Err("interfaces must be at most 64 names such as eth0 or br-lan");
        }
        if self.except.len() + self.servers.len() > MAX_NETWORKS {
            return Err("at most 10000 addresses and networks are possible");
        }
        if self.servers.iter().any(|network| network.prefix == 0) {
            return Err("servers contains a network with all addresses");
        }
        Ok(())
    }

    /// The rules as text. An error says why this format is not possible.
    pub fn text(&self, format: Format) -> Result<String, &'static str> {
        self.check()?;
        if self.interfaces.is_empty() && format != Format::Addresses {
            return Err("bypass.interfaces is empty, so there are no rules");
        }
        if matches!(format, Format::Nftables | Format::Iptables) && self.except.is_empty() {
            return Err("for a router, bypass.except must contain the addresses of pacod-gate: it has to reach its \
                        servers, and the devices have to reach it");
        }
        let mut out = String::new();
        // Writing into a text cannot fail.
        let _ = match format {
            Format::Own => self.nftables(&mut out, self.plain),
            // Another machine cannot redirect to this one without hiding who asks.
            Format::Nftables => self.nftables(&mut out, self.other_machine()),
            Format::Iptables => self.iptables(&mut out, self.other_machine()),
            Format::Addresses => self.servers.iter().try_for_each(|network| writeln!(out, "{network}")),
        };
        Ok(out)
    }

    fn other_machine(&self) -> Plain {
        if self.plain == Plain::Redirect { Plain::Block } else { self.plain }
    }

    fn nftables(&self, out: &mut String, plain: Plain) -> fmt::Result {
        let families = [("4", "ipv4_addr", "ip"), ("6", "ipv6_addr", "ip6")];
        let of = |networks: &[Network], v4: bool| -> Vec<String> {
            networks.iter().filter(|network| network.address.is_ipv4() == v4).map(Network::to_string).collect()
        };
        // The first two lines remove an earlier version, also if there is none. The whole text counts
        // as one change.
        writeln!(out, "table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{")?;
        for (family, kind, _) in families {
            for (set, networks) in [("except", &self.except), ("servers", &self.servers)] {
                let elements = of(networks, family == "4");
                if !elements.is_empty() {
                    writeln!(out, "\tset {set}{family} {{\n\t\ttype {kind}; flags interval; auto-merge")?;
                    writeln!(out, "\t\telements = {{ {} }}\n\t}}", elements.join(", "))?;
                }
            }
        }
        let interfaces: Vec<String> = self.interfaces.iter().map(|name| format!("\"{name}\"")).collect();
        let start = |out: &mut String| {
            writeln!(out, "\t\tiifname != {{ {} }} accept", interfaces.join(", "))?;
            for (family, _, protocol) in families {
                if !of(&self.except, family == "4").is_empty() {
                    writeln!(out, "\t\t{protocol} saddr @except{family} accept")?;
                    writeln!(out, "\t\t{protocol} daddr @except{family} accept")?;
                }
            }
            Ok(())
        };
        if plain == Plain::Redirect {
            writeln!(
                out,
                "\tchain to_pacod_gate {{\n\t\ttype nat hook prerouting priority dstnat - 5; policy accept;"
            )?;
            start(out)?;
            writeln!(out, "\t\tfib daddr type local accept")?;
            writeln!(out, "\t\tmeta l4proto {{ tcp, udp }} th dport 53 redirect to :53\n\t}}")?;
        }
        writeln!(out, "\tchain other_servers {{\n\t\ttype filter hook forward priority filter - 5; policy accept;")?;
        start(out)?;
        let mut refuse = |what: &str, ports: &str| {
            writeln!(out, "\t\t{what}tcp dport {ports} reject with tcp reset")?;
            writeln!(out, "\t\t{what}udp dport {ports} reject")
        };
        match (plain == Plain::Off, self.encrypted) {
            (false, true) => refuse("", "{ 53, 853 }")?,
            (false, false) => refuse("", "53")?,
            (true, true) => refuse("", "853")?,
            (true, false) => {}
        }
        for (family, _, protocol) in families {
            if !of(&self.servers, family == "4").is_empty() {
                refuse(&format!("{protocol} daddr @servers{family} "), "443")?;
            }
        }
        writeln!(out, "\t}}\n}}")
    }

    fn iptables(&self, out: &mut String, plain: Plain) -> fmt::Result {
        writeln!(out, "#!/bin/sh\n# Without an argument: activates the rules. With \"remove\": removes them.")?;
        for (program, v4) in [("iptables", true), ("ip6tables", false)] {
            let call = format!("{program} -w");
            let mine = |network: &&Network| network.address.is_ipv4() == v4;
            for interface in &self.interfaces {
                writeln!(out, "{call} -D FORWARD -i {interface} -j {CHAIN} 2>/dev/null")?;
            }
            writeln!(out, "{call} -F {CHAIN} 2>/dev/null\n{call} -X {CHAIN} 2>/dev/null")?;
            writeln!(out, "if [ \"$1\" != remove ]; then\n{call} -N {CHAIN}")?;
            for network in self.except.iter().filter(mine) {
                writeln!(out, "{call} -A {CHAIN} -s {network} -j RETURN\n{call} -A {CHAIN} -d {network} -j RETURN")?;
            }
            let mut refuse = |to: &str, port: u16| {
                writeln!(out, "{call} -A {CHAIN} {to}-p tcp --dport {port} -j REJECT --reject-with tcp-reset")?;
                writeln!(out, "{call} -A {CHAIN} {to}-p udp --dport {port} -j REJECT")
            };
            if plain != Plain::Off {
                refuse("", 53)?;
            }
            if self.encrypted {
                refuse("", 853)?;
            }
            for network in self.servers.iter().filter(mine) {
                refuse(&format!("-d {network} "), 443)?;
            }
            // Last, so that there is no moment with only a part of the rules.
            for interface in &self.interfaces {
                writeln!(out, "{call} -I FORWARD -i {interface} -j {CHAIN}")?;
            }
            writeln!(out, "fi")?;
        }
        Ok(())
    }
}

/// The table of `nft` that contains everything of this program.
const TABLE: &str = "pacod_gate";
const CHAIN: &str = "PACOD_GATE";

/// Removes all rules, also if there are none.
pub const NO_RULES: &str = "table inet pacod_gate\ndelete table inet pacod_gate\n";

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let longest = if matches!(self.address, IpAddr::V4(_)) { 32 } else { 128 };
        write!(f, "{}", self.address)?;
        if self.prefix == longest { Ok(()) } else { write!(f, "/{}", self.prefix) }
    }
}

impl Serialize for Network {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Network {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Network, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_known_server_is_an_address() {
        for text in KNOWN {
            assert_eq!(text.parse::<Network>().map(|network| network.to_string()).as_deref(), Ok(*text));
        }
        assert!(KNOWN.iter().any(|text| text.contains(':')) && KNOWN.iter().any(|text| !text.contains(':')));
    }

    /// The process with the rights believes nothing.
    #[test]
    fn nobody_can_write_own_rules() {
        let rules = |interface: &str, server: &str| {
            let text = format!(
                r#"{{"interfaces":["{interface}"],"except":[],"plain":"block","encrypted":true,"servers":["{server}"]}}"#
            );
            serde_json::from_str::<FirewallRules>(&text)
                .map_err(drop)
                .and_then(|rules| rules.text(Format::Own).map_err(drop))
        };
        assert!(rules("eth0", "192.0.2.0/24").is_ok());
        for interface in ["", "a b", "a\\\"b", "a\\nb", "-j", "a;b", "a}", "$x", "interface-with-16", "ä"] {
            assert!(rules(interface, "192.0.2.1").is_err(), "{interface}");
        }
        for server in ["0.0.0.0/0", "::/0", "192.0.2.1 }", "x", "192.0.2.1/24"] {
            assert!(rules("eth0", server).is_err(), "{server}");
        }
    }
}
