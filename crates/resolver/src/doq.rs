//! DNS over QUIC (RFC 9250): one stream for each query.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use pacod_gate_wire::MAX_MESSAGE;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, ConnectionError, Endpoint, TransportConfig, VarInt};
use rustls::pki_types::ServerName;

use crate::link::Failure;

/// The name of DNS over QUIC in the TLS handshake.
pub(crate) const PROTOCOL: &[u8] = b"doq";
/// The connection ends after this time without a packet.
const IDLE: Duration = Duration::from_secs(40);
/// Most bytes on the way for one answer, and for all together.
const STREAM_WINDOW: u32 = 2 + MAX_MESSAGE as u32;
const WINDOW: u32 = 1 << 20;

/// Ends when the last copy is dropped.
#[derive(Clone)]
pub(crate) struct Connection(quinn::Connection);

impl Connection {
    pub(crate) async fn open(
        address: SocketAddr,
        name: &ServerName<'static>,
        tls: Arc<rustls::ClientConfig>,
    ) -> Result<Connection, Failure> {
        let unusable = |error: String| Failure::Unreachable(error);
        let mut transport = TransportConfig::default();
        transport
            .max_idle_timeout(Some(IDLE.try_into().map_err(|_| unusable("wrong time".into()))?))
            // The server never starts a stream.
            .max_concurrent_bidi_streams(VarInt::from_u32(0))
            .max_concurrent_uni_streams(VarInt::from_u32(0))
            .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
            .receive_window(VarInt::from_u32(WINDOW))
            .datagram_receive_buffer_size(None);
        let tls = QuicClientConfig::try_from(tls).map_err(|error| unusable(error.to_string()))?;
        let mut config = ClientConfig::new(Arc::new(tls));
        config.transport_config(Arc::new(transport));
        let any: IpAddr = if address.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        // A socket of its own, so that nothing is left when the connection ends.
        let endpoint = Endpoint::client((any, 0).into()).map_err(|error| unusable(error.to_string()))?;
        let connecting = endpoint.connect_with(config, address, &name.to_str());
        let connection = connecting.map_err(|error| unusable(error.to_string()))?.await.map_err(handshake)?;
        Ok(Connection(connection))
    }

    /// `message` starts with its length, and its ID is 0.
    pub(crate) async fn exchange(&self, message: &[u8]) -> Result<Vec<u8>, Failure> {
        let (mut send, mut receive) = self.0.open_bi().await.map_err(|_| Failure::Lost)?;
        send.write_all(message).await.map_err(|_| Failure::Lost)?;
        // The end of the stream belongs to the query.
        send.finish().map_err(|_| Failure::Lost)?;
        let mut length = [0; 2];
        receive.read_exact(&mut length).await.map_err(|_| Failure::Lost)?;
        let mut answer = vec![0; u16::from_be_bytes(length).into()];
        receive.read_exact(&mut answer).await.map_err(|_| Failure::Lost)?;
        Ok(answer)
    }
}

/// Errors 0x100 to 0x1ff are those of TLS (RFC 9001).
fn handshake(error: ConnectionError) -> Failure {
    let (code, reason) = match &error {
        ConnectionError::TransportError(error) => (u64::from(error.code), error.reason.clone()),
        ConnectionError::ConnectionClosed(close) => {
            (u64::from(close.error_code), String::from_utf8_lossy(&close.reason).into_owned())
        }
        _ => return Failure::Unreachable(error.to_string()),
    };
    match code {
        // no_application_protocol
        0x178 => Failure::Encryption("the server does not offer DNS over QUIC".into()),
        0x100..=0x1ff if !reason.is_empty() => Failure::Encryption(reason),
        0x100..=0x1ff => Failure::Encryption(error.to_string()),
        _ => Failure::Unreachable(error.to_string()),
    }
}
