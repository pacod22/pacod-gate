//! DNS over QUIC (RFC 9250): one stream for each query.

use std::io;
use std::net::UdpSocket;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Connection, Endpoint, EndpointConfig, RecvStream, SendStream, ServerConfig, TransportConfig, VarInt};
use tokio::task::spawn_local;
use tokio::time::timeout;

use crate::doh::LONGEST;
use crate::server::{Origin, Worker};

pub(crate) const PROTOCOL: &[u8] = b"doq";
/// Queries of one connection at the same time.
const STREAMS: u32 = 32;
/// Error codes of RFC 9250.
const PROTOCOL_ERROR: VarInt = VarInt::from_u32(2);
const CANCELLED: VarInt = VarInt::from_u32(3);

/// Must run inside a runtime.
pub(crate) fn endpoint(socket: UdpSocket, tls: rustls::ServerConfig, idle: Duration) -> io::Result<Endpoint> {
    let mut transport = TransportConfig::default();
    transport
        .max_idle_timeout(Some(idle.try_into().map_err(io::Error::other)?))
        .max_concurrent_bidi_streams(VarInt::from_u32(STREAMS))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .stream_receive_window(VarInt::from_u32(2 + LONGEST as u32))
        .receive_window(VarInt::from_u32(1 << 16))
        .send_window(1 << 18)
        .datagram_receive_buffer_size(None);
    let tls = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
    let mut config = ServerConfig::with_crypto(Arc::new(tls));
    // The address says who asks, so it must not change during a connection.
    config.transport_config(Arc::new(transport)).migration(false);
    Endpoint::new(EndpointConfig::default(), Some(config), socket, Arc::new(quinn::TokioRuntime))
}

pub(crate) async fn serve(worker: Rc<Worker>, endpoint: Endpoint, handshake: Duration) {
    while let Some(incoming) = endpoint.accept().await {
        let address = incoming.remote_address().ip();
        // Strangers do not even learn that there is a server.
        let Some(origin) = worker.origin(address, true) else {
            incoming.ignore();
            continue;
        };
        let Some(place) = worker.connection(&origin) else {
            incoming.refuse();
            continue;
        };
        let worker = worker.clone();
        spawn_local(async move {
            let _place = place;
            let Ok(Ok(connection)) = timeout(handshake, incoming).await else { return };
            while let Ok((send, receive)) = connection.accept_bi().await {
                let (worker, connection) = (worker.clone(), connection.clone());
                spawn_local(async move {
                    let _ = timeout(handshake, answer(&worker, &connection, send, receive, origin)).await;
                });
            }
        });
    }
}

async fn answer(
    worker: &Worker,
    connection: &Connection,
    mut send: SendStream,
    mut receive: RecvStream,
    origin: Origin,
) {
    let message = receive.read_to_end(2 + LONGEST).await.unwrap_or_default();
    // The length, and an ID that is always 0.
    let request = match message.split_first_chunk::<2>() {
        Some((length, rest)) if usize::from(u16::from_be_bytes(*length)) == rest.len() && rest.starts_with(&[0, 0]) => {
            rest
        }
        _ => return connection.close(PROTOCOL_ERROR, b"no DNS query"),
    };
    let answer = match worker.at_once(request, &origin) {
        Ok(answer) => answer,
        Err(later) => worker.later(request, &origin, later).await,
    };
    let Some(answer) = answer else {
        let _ = send.reset(CANCELLED);
        return;
    };
    let Ok(length) = u16::try_from(answer.len()) else { return };
    if send.write_all(&[&length.to_be_bytes()[..], &answer].concat()).await.is_ok() {
        let _ = send.finish();
    }
}
