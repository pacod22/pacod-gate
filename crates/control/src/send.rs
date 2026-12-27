//! Sends messages to one receiver. Runs in a process of its own, so that nobody waits for it, and
//! so that a secret address is only in the memory of a process that ends at once.

use std::fmt::Write;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use hyper::{Request, Uri, header};
use pacod_gate_config::{MAX_CONFIG, Receiver, Severity, Transport, webhook};
use pacod_gate_resolver::tls;
use pacod_gate_resolver::upstream::Upstream;
use pacod_gate_sys::sandbox::Calls;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::alert::{Event, Message};
use crate::net;
use crate::update::protect;

/// Longest time for everything.
const TOTAL: Duration = Duration::from_secs(30);
/// How long a receiver has to complain. Syslog knows no confirmation.
const COMPLAIN: Duration = Duration::from_millis(300);
/// Longest text of a message. Every receiver must accept 480 bytes and should accept 2048.
const MAX_TEXT: usize = 1500;
/// Longest secret.
const MAX_SECRET: u64 = 4096;

/// Messages for one receiver.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Delivery {
    pub receiver: Receiver,
    /// The servers that know the address of the host.
    pub resolvers: Vec<pacod_gate_config::Upstream>,
    /// The name of this machine.
    pub host: String,
    pub messages: Vec<Message>,
}

/// The process that sends: reads a delivery from `input`. An error is a text for administrators and
/// contains neither the address nor the token of a webhook.
pub fn send_messages(input: impl Read) -> Result<String, String> {
    let delivery = serde_json::from_reader(input.take(4 * MAX_CONFIG as u64)).map_err(|error| error.to_string())?;
    let Delivery { receiver, .. } = &delivery;
    let own = [&receiver.url_file, &receiver.token_file].into_iter().flatten().map(PathBuf::as_path);
    let read: Vec<&Path> = own.chain(tls::ROOTS.iter().map(Path::new)).collect();
    protect(&read, Calls::Fetch)?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    let runtime = runtime.map_err(|error| error.to_string())?;
    let work = async { timeout(TOTAL, send(&delivery)).await.map_err(|_| "it took longer than 30 seconds")? };
    runtime.block_on(work)?;
    Ok("null".into())
}

async fn send(delivery: &Delivery) -> Result<(), String> {
    let receiver = &delivery.receiver;
    let (transport, host, port) = receiver.target()?;
    let resolvers = delivery.resolvers.iter().map(pacod_gate_config::Upstream::endpoint);
    let resolvers = resolvers.collect::<Result<Vec<_>, _>>()?;
    let upstream = Upstream::new(&resolvers, tls::roots(None).ok().as_ref())?;
    let connector = || {
        let roots = match &receiver.ca {
            Some(pem) => tls::authorities(pem.as_bytes()).map_err(|error| format!("ca: {error}")),
            None => tls::roots(None),
        };
        Ok::<_, String>(TlsConnector::from(tls::client(roots?, &[])?))
    };
    let target = (host, port);
    match transport {
        Transport::Udp => {
            let open = async |address: std::net::SocketAddr| {
                let any = if address.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                let socket = UdpSocket::bind(any).await?;
                socket.connect(address).await?;
                Ok(socket)
            };
            let socket = net::reach(&upstream, target, receiver.private, open).await?;
            let failed = |error: io::Error| format!("no connection: {error}");
            for message in &delivery.messages {
                socket.send(syslog(message, &delivery.host).as_bytes()).await.map_err(failed)?;
            }
            // Nobody there: the system reports it with the next use of the socket.
            match timeout(COMPLAIN, socket.recv(&mut [0; 1])).await {
                Ok(Err(error)) => Err(failed(error)),
                _ => Ok(()),
            }
        }
        Transport::Tcp => {
            let stream = net::reach(&upstream, target, receiver.private, TcpStream::connect).await?;
            write(stream, delivery).await
        }
        Transport::Tls => {
            let stream = net::reach_tls(&upstream, target, receiver.private, &connector()?).await?;
            write(stream, delivery).await
        }
        Transport::Https => post(delivery, &upstream, &connector()?).await,
    }
}

/// Every message with its length before it (RFC 6587 and 5425).
async fn write(mut stream: impl AsyncRead + AsyncWrite + Unpin, delivery: &Delivery) -> Result<(), String> {
    let mut text = String::new();
    for message in &delivery.messages {
        let line = syslog(message, &delivery.host);
        // Writing into a text cannot fail.
        let _ = write!(text, "{} {line}", line.len());
    }
    let failed = |error: io::Error| format!("the connection failed: {error}");
    stream.write_all(text.as_bytes()).await.map_err(failed)?;
    stream.shutdown().await.map_err(failed)?;
    // Whoever refuses the certificate or the connection says so now.
    match timeout(COMPLAIN, stream.read(&mut [0; 64])).await {
        Ok(Err(error)) if error.kind() != io::ErrorKind::UnexpectedEof => Err(failed(error)),
        _ => Ok(()),
    }
}

async fn post(delivery: &Delivery, upstream: &Upstream, tls: &TlsConnector) -> Result<(), String> {
    let receiver = &delivery.receiver;
    let url = match (&receiver.url, &receiver.url_file) {
        (Some(url), _) => url.clone(),
        (None, Some(path)) => secret(path)?,
        (None, None) => return Err("it has no address".into()),
    };
    // None of these errors quotes the address.
    let uri: Uri = webhook(&url)?.parse().map_err(|_| "the address of the webhook is wrong")?;
    let (authority, target) = net::authority(&uri)?;
    let body = serde_json::to_string(&Webhook {
        text: delivery.messages.iter().map(|message| chat(message, &delivery.host)).collect::<Vec<_>>().join("\n"),
        host: &delivery.host,
        messages: &delivery.messages,
    });
    let path = uri.path_and_query().map_or("/", |path| path.as_str());
    let mut request = Request::post(path)
        .header(header::HOST, authority)
        .header(header::USER_AGENT, "pacod-gate")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(path) = &receiver.token_file {
        let mut token = header::HeaderValue::from_str(&format!("Bearer {}", secret(path)?))
            .map_err(|_| "the token contains a character that is not possible")?;
        token.set_sensitive(true);
        request = request.header(header::AUTHORIZATION, token);
    }
    let request = request.body(body.map_err(|error| error.to_string())?);
    let stream = net::reach_tls(upstream, target, receiver.private, tls).await?;
    let response = net::exchange(stream, request.map_err(|_| "the address of the webhook is wrong")?).await?;
    match response.status() {
        status if status.is_success() => Ok(()),
        // Followed, it could carry the token to somebody else.
        status if status.is_redirection() => Err("the server redirects, which is not allowed for a webhook".into()),
        status => Err(format!("the server answers with status {}", status.as_u16())),
    }
}

#[derive(Serialize)]
struct Webhook<'a> {
    /// What chat programs show.
    text: String,
    host: &'a str,
    messages: &'a [Message],
}

pub(crate) fn secret(path: &Path) -> Result<String, String> {
    let wrong = |what: String| format!("{}: {what}", path.display());
    let mut text = String::new();
    let file = File::open(path).map_err(|error| wrong(error.to_string()))?;
    file.take(MAX_SECRET + 1).read_to_string(&mut text).map_err(|_| wrong("it cannot be read as text".into()))?;
    let text = text.trim();
    if text.is_empty() || text.len() as u64 > MAX_SECRET || text.contains(char::is_control) {
        return Err(wrong("it must contain one line with at most 4096 characters".into()));
    }
    Ok(text.into())
}

/// The line that people read.
fn sentence(message: &Message) -> String {
    match message.event {
        Event::Problem | Event::Event | Event::Query | Event::Audit | Event::Test => message.text.clone(),
        Event::Resolved => format!("resolved: {}", message.text),
    }
}

/// A line for a chat. A name that a device asked for must not become a link or call people.
fn chat(message: &Message, host: &str) -> String {
    let text = format!("pacod-gate on {host}: {}: {}", message.level.word(), crate::printable(&sentence(message)));
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// A message in the form of RFC 5424. It has no structured data, because the name of an own field
/// needs a number that IANA assigns to an organisation.
fn syslog(message: &Message, host: &str) -> String {
    let severity = match (message.event, message.level) {
        (Event::Query, _) => 6,
        (Event::Resolved | Event::Test, _) | (_, Severity::Notice) => 5,
        (_, Severity::Warning) => 4,
        (_, Severity::Error) => 3,
    };
    // The facility for services of the system.
    let priority = 3 * 8 + severity;
    let word = |text: &str, longest: usize| {
        let word: String = text.chars().filter(char::is_ascii_graphic).take(longest).collect();
        if word.is_empty() { "-".to_string() } else { word }
    };
    let mut text = String::new();
    for c in sentence(message).chars() {
        // Only ASCII, so that no receiver can take a part of it for something else.
        if matches!(c, ' '..='~') {
            text.push(c)
        } else {
            text.extend(c.escape_unicode())
        }
        if text.len() >= MAX_TEXT {
            text.truncate(MAX_TEXT);
            break;
        }
    }
    let (host, kind) = (word(host, 255), word(&message.kind, 32));
    format!("<{priority}>1 {} {host} pacod-gate - {kind} - {text}", crate::time::rfc3339(message.time))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(text: &str) -> Message {
        Message {
            time: 1_798_761_599_042,
            event: Event::Problem,
            level: Severity::Error,
            kind: "dns-stopped".into(),
            subject: String::new(),
            text: text.into(),
        }
    }

    #[test]
    fn syslog_has_the_form_of_the_standard() {
        let line = syslog(&message("the DNS process is not running"), "gate");
        assert_eq!(
            line,
            "<27>1 2026-12-31T23:59:59.042Z gate pacod-gate - dns-stopped - the DNS process is not running"
        );
        let query = Message { event: Event::Query, ..message("name=a.example") };
        assert!(syslog(&query, "a b\n").starts_with("<30>1 2026-12-31T23:59:59.042Z ab pacod-gate - "));
        assert!(syslog(&query, "").contains("Z - pacod-gate"));
    }

    #[test]
    fn nothing_from_outside_changes_a_message() {
        let evil = "a\n<27>1 2026 - \0\u{1b}[2J\u{2028}\u{202e}ä<!channel> & <https://evil.example|here>";
        let line = syslog(&message(evil), "gate");
        assert!(line.bytes().all(|byte| (b' '..=b'~').contains(&byte)), "{line}");
        let shown = chat(&message(evil), "gate");
        assert!(!shown.contains(['<', '>', '\n', '\u{1b}']), "{shown}");
        assert!(syslog(&message(&"\u{1b}".repeat(5000)), "gate").len() < 2048);
    }
}
