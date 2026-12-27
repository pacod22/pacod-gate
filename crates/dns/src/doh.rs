//! DNS over HTTPS (RFC 8484) with HTTP/2.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use bytes::Bytes;
use h2::server::{Builder, SendResponse};
use h2::{Reason, RecvStream};
use http::{Method, Request, Response, StatusCode, header};
use pacod_gate_wire::{Header, Question, Records, qtype};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::spawn_local;
use tokio::time::timeout;

use crate::server::{Origin, Place, Worker};

pub(crate) const PROTOCOL: &[u8] = b"h2";
/// The only path.
pub(crate) const PATH: &str = "/dns-query";
const TYPE: &str = "application/dns-message";
/// Longest query. Real ones have less than 600 bytes, even with padding.
pub(crate) const LONGEST: usize = 4096;
/// Queries of one connection at the same time.
const STREAMS: u32 = 32;
/// Most bytes of the headers of a request. A query in the address needs a third more than its length.
const HEADERS: u32 = 8 << 10;

/// Counts the requests that run.
struct Running(Rc<Cell<usize>>);

impl Running {
    fn new(count: &Rc<Cell<usize>>) -> Running {
        count.set(count.get() + 1);
        Running(count.clone())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

pub(crate) async fn serve<S>(
    worker: Rc<Worker>,
    stream: S,
    origin: Origin,
    place: Place,
    patience: Duration,
) -> Result<(), h2::Error>
where
    S: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let mut builder = Builder::new();
    builder
        .max_concurrent_streams(STREAMS)
        .max_header_list_size(HEADERS)
        .initial_window_size(LONGEST as u32)
        .initial_connection_window_size(1 << 16)
        .max_send_buffer_size(1 << 16);
    let Ok(connection) = timeout(patience, builder.handshake::<_, Bytes>(stream)).await else { return Ok(()) };
    let mut connection = connection?;
    let _place = place;
    let count = Rc::new(Cell::new(0));
    loop {
        // Also moves the data of all requests that run.
        match timeout(patience, connection.accept()).await {
            Ok(Some(request)) => {
                let (request, respond) = request?;
                let (worker, running) = (worker.clone(), Running::new(&count));
                spawn_local(async move {
                    let _running = running;
                    let _ = timeout(patience, answer(&worker, request, respond, origin)).await;
                });
            }
            Ok(None) => return Ok(()),
            Err(_) if count.get() > 0 => {}
            Err(_) => return Ok(()),
        }
    }
}

async fn answer(
    worker: &Worker,
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    origin: Origin,
) -> Result<(), h2::Error> {
    let query = match query(request).await {
        Ok(query) => query,
        Err(status) => {
            let mut response = Response::new(());
            *response.status_mut() = status;
            respond.send_response(response, true)?;
            return Ok(());
        }
    };
    let answer = match worker.at_once(&query, &origin) {
        Ok(answer) => answer,
        Err(later) => worker.later(&query, &origin, later).await,
    };
    let Some(answer) = answer else {
        // No answer, like for a query over UDP.
        respond.send_reset(Reason::CANCEL);
        return Ok(());
    };
    let response = Response::builder()
        .header(header::CONTENT_TYPE, TYPE)
        .header(header::CONTENT_LENGTH, answer.len())
        .header(header::CACHE_CONTROL, format!("max-age={}", lifetime(&answer)));
    let Ok(response) = response.body(()) else { return Ok(()) };
    respond.send_response(response, false)?.send_data(answer.into(), true)
}

/// The query in a request, or the status of the refusal.
async fn query(request: Request<RecvStream>) -> Result<Vec<u8>, StatusCode> {
    if request.uri().path() != PATH {
        return Err(StatusCode::NOT_FOUND);
    }
    match *request.method() {
        Method::GET => from_address(request.uri().query().unwrap_or_default()).ok_or(StatusCode::BAD_REQUEST),
        Method::POST => {
            if request.headers().get(header::CONTENT_TYPE).is_none_or(|kind| kind.as_bytes() != TYPE.as_bytes()) {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            let mut body = request.into_body();
            let mut query = Vec::new();
            while let Some(data) = body.data().await {
                let data = data.map_err(|_| StatusCode::BAD_REQUEST)?;
                if query.len() + data.len() > LONGEST {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                query.extend_from_slice(&data);
                body.flow_control().release_capacity(data.len()).map_err(|_| StatusCode::BAD_REQUEST)?;
            }
            Ok(query)
        }
        _ => Err(StatusCode::METHOD_NOT_ALLOWED),
    }
}

/// The query in `dns=...`: base64url without padding (RFC 4648). Every message has only one spelling.
pub fn from_address(text: &str) -> Option<Vec<u8>> {
    let text = text.split('&').find_map(|part| part.strip_prefix("dns="))?;
    if text.len() > LONGEST.div_ceil(3) * 4 || text.len() % 4 == 1 {
        return None;
    }
    let mut message = Vec::with_capacity(text.len() * 3 / 4);
    let (mut bits, mut count) = (0_u32, 0);
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        bits = bits << 6 | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            message.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    (bits == 0 && message.len() <= LONGEST).then_some(message)
}

/// The shortest lifetime in an answer, 0 without records: so nobody keeps it for longer.
fn lifetime(answer: &[u8]) -> u32 {
    let (Ok(header), Ok(question)) = (Header::parse(answer), Question::parse(answer)) else { return 0 };
    let records = Records::after_question(answer, &header, &question).flatten();
    records.filter(|record| record.rtype != qtype::OPT).map(|record| record.ttl).min().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::from_address;

    #[test]
    fn queries_in_addresses() {
        // The example of RFC 8484.
        let found = from_address("dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB").expect("a query");
        assert_eq!(found, b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x03www\x07example\x03com\0\0\x01\0\x01");
        assert_eq!(from_address("x=1&dns=_-8&y"), Some(vec![0xff, 0xef]));
        for text in ["", "dns", "x=AAAA", "dns=A", "dns=AAA=", "dns=AA+A", "dns=AA/A", "dns=AB", "dns=%41AAA"] {
            assert_eq!(from_address(text), None, "{text}");
        }
        assert_eq!(from_address(&format!("dns={}", "AAAA".repeat(1365))).map(|query| query.len()), Some(4095));
        assert_eq!(from_address(&format!("dns={}", "AAAA".repeat(1366))), None);
    }
}
