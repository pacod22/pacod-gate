use std::path::Path;

use pacod_gate_qlog::Level;
use serde::{Deserialize, Serialize};

use crate::schema::Receiver;
use crate::text::name;
use crate::{Config, Problem};

/// Each one has a thread of its own.
const MAX_RECEIVERS: usize = 8;
/// Longest address of a webhook.
const MAX_URL: usize = 2048;

/// How important a message is.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Good to know.
    Notice,
    /// Somebody should look at it.
    #[default]
    Warning,
    /// Something does not work.
    Error,
}

impl Severity {
    /// Reads the word that the configuration uses.
    pub fn parse(text: &str) -> Option<Severity> {
        [Severity::Notice, Severity::Warning, Severity::Error].into_iter().find(|severity| severity.word() == text)
    }

    /// The word that the configuration uses.
    pub fn word(self) -> &'static str {
        match self {
            Severity::Notice => "notice",
            Severity::Warning => "warning",
            Severity::Error => "error",
        }
    }
}

/// How messages get to a receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// Syslog, one message in each packet (RFC 5426).
    Udp,
    /// Syslog without encryption (RFC 6587).
    Tcp,
    /// Syslog with encryption (RFC 5425).
    Tls,
    /// A webhook.
    Https,
}

/// A receiver whose entry is correct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked<'a> {
    /// The entry.
    pub settings: &'a Receiver,
    /// The least important messages for it.
    pub level: Severity,
}

impl Checked<'_> {
    /// Whether the address looks like one that nobody else may know.
    pub(crate) fn is_secret(&self) -> bool {
        let path = self.settings.url.as_deref().and_then(|url| url.strip_prefix("https://")?.split_once('/'));
        path.is_some_and(|(_, path)| path.contains('?') || path.split('/').any(|part| part.len() >= 16))
    }
}

impl Receiver {
    /// Transport, host and port. A webhook has a complete address instead, so its host is empty.
    pub fn target(&self) -> Result<(Transport, &str, u16), &'static str> {
        let url = match (&self.url, &self.url_file) {
            (Some(url), None) => url,
            (None, Some(_)) => return Ok((Transport::Https, "", 443)),
            _ => return Err("either url or url_file is needed"),
        };
        if url.starts_with("https://") {
            return webhook(url).map(|_| (Transport::Https, "", 443));
        }
        let wrong = "its address must start with udp://, tcp:// or tls:// for syslog, or https:// for a webhook";
        let (scheme, rest) = url.split_once("://").ok_or(wrong)?;
        let (transport, port) = match scheme {
            "udp" => (Transport::Udp, 514),
            "tcp" => (Transport::Tcp, 601),
            "tls" => (Transport::Tls, 6514),
            _ => return Err(wrong),
        };
        if let Some(address) = pacod_gate_resolver::endpoint::address(rest, port) {
            let host = match rest.strip_prefix('[') {
                Some(rest) => rest.split(']').next().unwrap_or(rest),
                None if address.is_ipv4() => rest.split(':').next().unwrap_or(rest),
                None => rest,
            };
            return Ok((transport, host, address.port()));
        }
        let wrong = "its address must consist of a host and a port, such as tls://logs.example.com:6514";
        let (host, port) = match rest.split_once(':') {
            Some((host, port)) => (host, port.parse().ok().filter(|port| *port != 0).ok_or(wrong)?),
            None => (rest, port),
        };
        // An address that is not allowed, such as 0.0.0.0, is not a name either.
        let is_name = !matches!(host, "" | ".") && name(host).is_ok() && host.parse::<std::net::IpAddr>().is_err();
        if is_name { Ok((transport, host, port)) } else { Err(wrong) }
    }
}

/// Checks the address of a webhook, which can also come from a file.
pub fn webhook(url: &str) -> Result<&str, &'static str> {
    let rest = url.strip_prefix("https://").ok_or("the address of a webhook must start with https://")?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let printable = url.bytes().all(|byte| byte.is_ascii_graphic());
    if host.is_empty() || host.contains('@') || !printable || url.len() > MAX_URL {
        return Err("the address of the webhook is wrong");
    }
    Ok(url)
}

impl Config {
    /// Everybody who is told about problems.
    pub fn receivers(&self) -> Result<Vec<Checked<'_>>, Problem> {
        if self.receiver.len() > MAX_RECEIVERS {
            return Err(Problem::new("receiver", "at most 8 are possible"));
        }
        let hidden = matches!(Level::parse(&self.log.level), Some(Level::Counters | Level::Off));
        let needs_log = "it needs the query log, but log.level keeps no single queries";
        for list in self.list.iter().filter(|list| list.alert.is_some()) {
            let wrong = |what| Problem::new(format!("list {}", list.name), what);
            if list.alert.as_deref().and_then(Severity::parse).is_none() {
                return Err(wrong("alert must be notice, warning or error"));
            }
            if list.action != "block" {
                return Err(wrong("alert is possible only for a list that blocks"));
            }
            if hidden {
                return Err(wrong(needs_log));
            }
        }
        let mut found: Vec<Checked> = Vec::new();
        for (number, settings) in (1..).zip(&self.receiver) {
            let wrong = |what| Problem::new(format!("receiver {number}"), what);
            if !crate::compile::is_label(&settings.name) {
                return Err(wrong("its name must consist of 1 to 40 of the characters a-z, 0-9, - and _"));
            }
            if found.iter().any(|other| other.settings.name == settings.name) {
                return Err(wrong("another receiver has the same name"));
            }
            let (transport, ..) = settings.target().map_err(wrong)?;
            let level = settings.level.as_deref().map_or(Some(Severity::default()), Severity::parse);
            let level = level.ok_or_else(|| wrong("level must be notice, warning or error"))?;
            let files = [&settings.url_file, &settings.token_file];
            if files.into_iter().flatten().any(|path| !Path::is_absolute(path)) {
                return Err(wrong("a file must be given with its complete path"));
            }
            if settings.token_file.is_some() && transport != Transport::Https {
                return Err(wrong("only a webhook has a token"));
            }
            if settings.ca.is_some() && matches!(transport, Transport::Udp | Transport::Tcp) {
                return Err(wrong("ca is only for tls:// and https://"));
            }
            if settings.queries {
                match transport {
                    Transport::Https => return Err(wrong("the query log goes only to syslog, not to a webhook")),
                    // Everybody on the way could read who visits what.
                    Transport::Udp | Transport::Tcp if !settings.private => {
                        return Err(wrong("the query log leaves the own network only with tls://"));
                    }
                    _ if hidden => return Err(wrong(needs_log)),
                    _ => {}
                }
            }
            if settings.audit && matches!(transport, Transport::Udp | Transport::Tcp) && !settings.private {
                // Everybody on the way could read it, and change it.
                return Err(wrong("the audit log leaves the own network only with tls:// or https://"));
            }
            found.push(Checked { settings, level });
        }
        Ok(found)
    }
}
