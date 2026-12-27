//! How an upstream server is reached.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use rustls::pki_types::ServerName;

/// Longest text with certificate authorities.
const MAX_CA: usize = 64 * 1024;
const MAX_PATH: usize = 1024;

/// An upstream server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// Its address. Never a name: that name would have to be asked for without encryption.
    pub address: SocketAddr,
    /// How it is asked.
    pub transport: Transport,
}

/// How a server is asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transport {
    /// UDP, and TCP for long answers. Everybody on the way can read and disturb it.
    Plain,
    /// DNS over TLS (RFC 7858).
    Tls(Identity),
    /// DNS over HTTPS (RFC 8484), with the path.
    Https(Identity, String),
    /// DNS over QUIC (RFC 9250).
    Quic(Identity),
}

/// How an encrypted server proves who it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// The name or address in its certificate.
    pub name: ServerName<'static>,
    /// The only certificate authorities that count for it, as PEM; without it, those of the system.
    pub ca: Option<String>,
}

impl Endpoint {
    /// Reads an address such as `tls://9.9.9.9`. An error is a text for administrators.
    pub fn parse(url: &str, name: Option<&str>, ca: Option<&str>) -> Result<Endpoint, &'static str> {
        const FORM: &str =
            "the address must look like tls://9.9.9.9, https://9.9.9.9/dns-query, quic://9.9.9.9 or udp://9.9.9.9";
        const HOST: &str = "it is not the IP address of a server; the name of the server belongs into name";
        let (scheme, rest) = url.split_once("://").ok_or(FORM)?;
        let (host, path) = match rest.find('/') {
            Some(at) if scheme == "https" => rest.split_at(at),
            _ => (rest, "/dns-query"),
        };
        let port = match scheme {
            "udp" => 53,
            "tls" | "quic" => 853,
            "https" => 443,
            _ => return Err(FORM),
        };
        let address = address(host, port).ok_or(HOST)?;
        if scheme == "udp" {
            if name.is_some() || ca.is_some() {
                return Err("name and ca are only for encrypted servers");
            }
            return Ok(Endpoint::from(address));
        }
        let name = match name {
            Some(name) => ServerName::try_from(name.to_string()).map_err(|_| "name is not the name of a server")?,
            None => ServerName::IpAddress(address.ip().into()),
        };
        if let Some(ca) = ca {
            if ca.len() > MAX_CA {
                return Err("ca is longer than 64 KB");
            }
            crate::tls::authorities(ca.as_bytes()).map_err(|_| "ca contains no certificate authority in PEM form")?;
        }
        let identity = Identity { name, ca: ca.map(String::from) };
        let transport = if scheme == "tls" {
            Transport::Tls(identity)
        } else if scheme == "quic" {
            Transport::Quic(identity)
        } else {
            let proper = path.len() <= MAX_PATH && path.bytes().all(|byte| byte.is_ascii_graphic());
            if !proper || path.contains(['{', '#', '"', '\\']) || path.parse::<http::uri::PathAndQuery>().is_err() {
                return Err("the path of the address is wrong");
            }
            Transport::Https(identity, path.to_string())
        };
        Ok(Endpoint { address, transport })
    }

    /// Whether nobody on the way can read the questions.
    pub fn encrypted(&self) -> bool {
        self.transport != Transport::Plain
    }
}

impl From<SocketAddr> for Endpoint {
    /// A server without encryption.
    fn from(address: SocketAddr) -> Endpoint {
        Endpoint { address, transport: Transport::Plain }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (scheme, port, path) = match &self.transport {
            Transport::Plain => ("udp", 53, ""),
            Transport::Tls(_) => ("tls", 853, ""),
            Transport::Https(_, path) => ("https", 443, &path[..]),
            Transport::Quic(_) => ("quic", 853, ""),
        };
        match self.address {
            address if address.port() != port => write!(f, "{scheme}://{address}{path}"),
            SocketAddr::V4(address) => write!(f, "{scheme}://{}{path}", address.ip()),
            SocketAddr::V6(address) => write!(f, "{scheme}://[{}]{path}", address.ip()),
        }
    }
}

/// The address of a server, with this port if the text names none.
pub fn address(text: &str, port: u16) -> Option<SocketAddr> {
    let found = match text.parse::<IpAddr>() {
        Ok(address) => SocketAddr::new(address, port),
        Err(_) => match text.strip_prefix('[').and_then(|text| text.strip_suffix(']')) {
            Some(address) => SocketAddr::new(address.parse::<Ipv6Addr>().ok()?.into(), port),
            None => text.parse().ok()?,
        },
    };
    (found.port() != 0 && !found.ip().is_unspecified() && !found.ip().is_multicast()).then_some(found)
}

#[cfg(test)]
mod tests {
    use super::Endpoint;

    #[test]
    fn addresses_are_read_and_written() {
        for (url, name, shown) in [
            ("udp://9.9.9.9", None, "udp://9.9.9.9"),
            ("udp://[2620:fe::fe]:5353", None, "udp://[2620:fe::fe]:5353"),
            ("tls://9.9.9.9", Some("dns.quad9.net"), "tls://9.9.9.9"),
            ("tls://9.9.9.9:853", None, "tls://9.9.9.9"),
            ("tls://[2620:fe::fe]", None, "tls://[2620:fe::fe]"),
            ("quic://9.9.9.9", Some("dns.quad9.net"), "quic://9.9.9.9"),
            ("https://9.9.9.9", None, "https://9.9.9.9/dns-query"),
            ("https://9.9.9.9:8443/own?x=1", Some("dns.quad9.net"), "https://9.9.9.9:8443/own?x=1"),
        ] {
            let endpoint = Endpoint::parse(url, name, None).expect(url);
            assert_eq!(endpoint.to_string(), shown);
            assert_eq!(endpoint.encrypted(), !url.starts_with("udp"));
        }
    }

    #[test]
    fn wrong_addresses_are_refused() {
        for (url, name, ca, expected) in [
            ("9.9.9.9", None, None, "must look like"),
            ("http://9.9.9.9/dns-query", None, None, "must look like"),
            ("quic://9.9.9.9/x", None, None, "not the IP address"),
            ("tls://dns.quad9.net", None, None, "belongs into name"),
            ("https://dns.quad9.net/dns-query", None, None, "belongs into name"),
            ("tls://9.9.9.9/x", None, None, "not the IP address"),
            ("tls://0.0.0.0", None, None, "not the IP address"),
            ("tls://9.9.9.9:0", None, None, "not the IP address"),
            ("tls://9.9.9.9", Some("a b"), None, "name is not"),
            ("tls://9.9.9.9", None, Some("nothing"), "no certificate authority"),
            ("udp://9.9.9.9", Some("dns.quad9.net"), None, "only for encrypted"),
            ("https://9.9.9.9/dns-query{?dns}", None, None, "path"),
            ("https://9.9.9.9/a b", None, None, "path"),
        ] {
            let error = Endpoint::parse(url, name, ca).expect_err(url);
            assert!(error.contains(expected), "{url}: {error}");
        }
    }
}
