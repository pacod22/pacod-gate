//! Connections to servers on the network, from a process of its own.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hyper::body::{Body, Incoming};
use hyper::client::conn::http1;
use hyper::{Request, Response, Uri};
use pacod_gate_policy::is_public;
use pacod_gate_resolver::upstream::{Ask, Upstream};
use pacod_gate_wire::{Header, Name, Question, Records, qtype};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::io::Io;

const CONNECT: Duration = Duration::from_secs(10);
/// Longest pause until an answer starts.
const PAUSE: Duration = Duration::from_secs(30);

/// Looks up a host, and calls `open` with one address after the other until it succeeds.
pub(crate) async fn reach<T>(
    upstream: &Upstream,
    (host, port): (&str, u16),
    private: bool,
    open: impl AsyncFn(SocketAddr) -> io::Result<T>,
) -> Result<T, String> {
    let addresses = match host.parse::<IpAddr>() {
        Ok(address) => vec![address],
        Err(_) => resolve(upstream, host).await?,
    };
    // Checked here and not by name, so that no answer of a DNS server leads into the own network.
    let allowed: Vec<_> = addresses.iter().filter(|address| private || is_public(**address)).collect();
    if allowed.is_empty() {
        return Err("the host is in a private network; if that is right, set private = true".into());
    }
    let mut last = String::new();
    for address in allowed {
        match timeout(CONNECT, open((*address, port).into())).await {
            Ok(Ok(opened)) => return Ok(opened),
            Ok(Err(error)) => last = error.to_string(),
            Err(_) => last = "no answer within 10 seconds".into(),
        }
    }
    Err(format!("no connection: {last}"))
}

/// A connection with TLS. The certificate must be for this host.
pub(crate) async fn reach_tls(
    upstream: &Upstream,
    (host, port): (&str, u16),
    private: bool,
    tls: &TlsConnector,
) -> Result<impl AsyncRead + AsyncWrite + Unpin + Send + 'static, String> {
    let name = ServerName::try_from(host.to_string()).map_err(|_| "the address has no proper host")?;
    let open = async |address: SocketAddr| tls.connect(name.clone(), TcpStream::connect(address).await?).await;
    reach(upstream, (host, port), private, open).await
}

/// Host and port of an address, as written there and for a connection.
pub(crate) fn authority(uri: &Uri) -> Result<(&str, (&str, u16)), String> {
    if uri.scheme_str() != Some("https") {
        return Err("only https:// is allowed, also after a redirect".into());
    }
    let authority = uri.authority().filter(|authority| !authority.as_str().contains('@'));
    let authority = authority.ok_or("the address has no proper host")?;
    let host = authority.host().trim_start_matches('[').trim_end_matches(']');
    Ok((authority.as_str(), (host, authority.port_u16().unwrap_or(443))))
}

/// Sends one request over a new connection. Returns the start of the answer.
pub(crate) async fn exchange<B>(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    request: Request<B>,
) -> Result<Response<Incoming>, String>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync,
{
    let failed = |error: hyper::Error| format!("the connection failed: {error}");
    let (mut sender, connection) = http1::handshake(Io::new(stream)).await.map_err(failed)?;
    // Ends with the runtime. Its error also reaches whoever waits for the answer.
    drop(tokio::spawn(async move { drop(connection.await) }));
    timeout(PAUSE, sender.send_request(request)).await.map_err(|_| "no answer within 30 seconds")?.map_err(failed)
}

/// Asks for both kinds of addresses at the same time. IPv4 comes first.
async fn resolve(upstream: &Upstream, host: &str) -> Result<Vec<IpAddr>, String> {
    let name = Name::from_text(host).map_err(|_| "the address has no proper host")?;
    let ask = |qtype| Ask { name, qtype, dnssec_ok: false, checking_disabled: false, source: 0 };
    let (ask_v4, ask_v6) = (ask(qtype::A), ask(qtype::AAAA));
    let (v4, v6) = tokio::join!(upstream.ask(&ask_v4), upstream.ask(&ask_v6));
    let mut addresses = Vec::new();
    for reply in [v4, v6].iter().flatten() {
        let message = &reply.message[..];
        let (Ok(header), Ok(question)) = (Header::parse(message), Question::parse(message)) else { continue };
        for record in Records::new(message, question.end, header.counts[1].into()).flatten() {
            let data = &message[record.data];
            match record.rtype {
                qtype::A => addresses.extend(<[u8; 4]>::try_from(data).map(IpAddr::from)),
                qtype::AAAA => addresses.extend(<[u8; 16]>::try_from(data).map(IpAddr::from)),
                _ => {}
            }
        }
    }
    addresses.truncate(8);
    if addresses.is_empty() { Err(format!("no DNS server knows an address of {name}")) } else { Ok(addresses) }
}
