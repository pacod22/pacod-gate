//! DNS over HTTPS (RFC 8484) with HTTP/2.

use std::net::SocketAddr;

use bytes::Bytes;
use h2::client::{Builder, SendRequest};
use http::{Request, StatusCode, Uri, header};
use pacod_gate_wire::MAX_MESSAGE;
use rustls::pki_types::ServerName;

use crate::link::{Failure, Stream};

/// The name of HTTP/2 in the TLS handshake.
pub(crate) const PROTOCOL: &[u8] = b"h2";
const TYPE: &str = "application/dns-message";
/// Most bytes of the headers of an answer.
const MAX_HEADERS: u32 = 16 * 1024;

pub(crate) fn missing() -> Failure {
    Failure::Encryption("the server does not offer HTTP/2".into())
}

/// The address of the service.
pub(crate) fn uri(name: &ServerName, address: SocketAddr, path: &str) -> Result<Uri, String> {
    let host = match name {
        ServerName::DnsName(name) => name.as_ref().to_string(),
        _ if address.is_ipv6() => format!("[{}]", address.ip()),
        _ => address.ip().to_string(),
    };
    let port = if address.port() == 443 { String::new() } else { format!(":{}", address.port()) };
    format!("https://{host}{port}{path}").parse().map_err(|_| "the address is wrong".into())
}

/// Ends when the last copy is dropped.
#[derive(Clone)]
pub(crate) struct Connection {
    sender: SendRequest<Bytes>,
    uri: Uri,
}

impl Connection {
    pub(crate) async fn new(stream: Stream, uri: Uri) -> Result<Connection, Failure> {
        if stream.get_ref().1.alpn_protocol() != Some(PROTOCOL) {
            return Err(missing());
        }
        let mut builder = Builder::new();
        builder.enable_push(false).max_header_list_size(MAX_HEADERS);
        let (sender, connection) =
            builder.handshake(stream).await.map_err(|error| Failure::Unreachable(error.to_string()))?;
        // Its error reaches everybody who waits for an answer.
        tokio::spawn(async move { drop(connection.await) });
        Ok(Connection { sender, uri })
    }

    pub(crate) async fn exchange(&self, message: &[u8]) -> Result<Vec<u8>, Failure> {
        let lost = |_: h2::Error| Failure::Lost;
        let request = Request::post(self.uri.clone())
            .header(header::CONTENT_TYPE, TYPE)
            .header(header::ACCEPT, TYPE)
            .header(header::CONTENT_LENGTH, message.len())
            .body(())
            .map_err(|error| Failure::Useless(error.to_string()))?;
        let mut sender = self.sender.clone().ready().await.map_err(lost)?;
        let (response, mut body) = sender.send_request(request, false).map_err(lost)?;
        body.send_data(Bytes::copy_from_slice(message), true).map_err(lost)?;
        let response = response.await.map_err(lost)?;
        if response.status() != StatusCode::OK {
            return Err(Failure::Useless(format!("the server answers with status {}", response.status().as_u16())));
        }
        if response.headers().get(header::CONTENT_TYPE).is_none_or(|value| value.as_bytes() != TYPE.as_bytes()) {
            return Err(Failure::Useless("the server answers with something else than DNS".into()));
        }
        let mut body = response.into_body();
        let mut answer = Vec::new();
        while let Some(data) = body.data().await {
            let data = data.map_err(lost)?;
            if answer.len() + data.len() > MAX_MESSAGE {
                return Err(Failure::Useless("the answer is too long".into()));
            }
            answer.extend_from_slice(&data);
            body.flow_control().release_capacity(data.len()).map_err(lost)?;
        }
        Ok(answer)
    }
}
