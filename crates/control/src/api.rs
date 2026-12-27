//! The API over HTTP on a Unix socket: server and client.

use std::convert::Infallible;
use std::fs::File;
use std::future::poll_fn;
use std::io::{self, Read, Seek, Write};
use std::os::unix::net::UnixListener as StdListener;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::service::service_fn;
use hyper::{Request, Response, header};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::timeout;

use crate::answers::Failure;
use crate::call::Call;
use crate::io::Io;
use crate::login::Caller;
use crate::service::Service;

/// Connections at the same time. Each one needs a thread while its call runs.
const CONNECTIONS: usize = 16;
/// How long a client may take to send its request.
const RECEIVE: Duration = Duration::from_secs(30);
/// Size of the parts in which something large is sent.
const PART: usize = 64 << 10;
/// Longest error that the client reads.
const MAX_ERROR: usize = 64 << 10;

/// Answers calls until an error of the system. Needs a thread of its own.
pub fn serve(listener: StdListener, service: Arc<Service>) -> io::Result<Infallible> {
    let runtime =
        tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(CONNECTIONS + 1).build()?;
    listener.set_nonblocking(true)?;
    runtime.block_on(async move {
        let listener = UnixListener::from_std(listener)?;
        let places = Arc::new(Semaphore::new(CONNECTIONS));
        loop {
            // Never closed, so there is always a place in the end.
            let place = places.clone().acquire_owned().await.map_err(io::Error::other)?;
            let Ok((stream, _)) = listener.accept().await else {
                // For example too many open files.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            // Who opened the connection, as the system says. Nobody can choose this.
            let Ok(peer) = stream.peer_cred() else { continue };
            let caller = Caller::Local { uid: peer.uid() };
            let service = service.clone();
            tokio::spawn(async move {
                let _place = place;
                let answer = service_fn(move |request| {
                    let (service, caller) = (service.clone(), caller.clone());
                    async move { Ok::<_, Infallible>(answer(service, caller, request).await) }
                });
                // Errors concern only this client, and it notices them itself.
                let _ = hyper::server::conn::http1::Builder::new()
                    .timer(Timer)
                    .header_read_timeout(RECEIVE)
                    .keep_alive(false)
                    .serve_connection(Io::new(stream), answer)
                    .await;
            });
        }
    })
}

async fn answer(service: Arc<Service>, caller: Caller, request: Request<Incoming>) -> Response<Answer> {
    match start(service, caller, request).await {
        Ok(response) => response,
        Err(failure) => failed(&failure),
    }
}

pub(crate) fn failed(failure: &Failure) -> Response<Answer> {
    respond(failure.status, "application/json", Answer::new(serde_json::to_vec(failure).unwrap_or_default()))
}

async fn start(service: Arc<Service>, caller: Caller, request: Request<Incoming>) -> Result<Response<Answer>, Failure> {
    let address = request.uri().path_and_query().map_or("/", |address| address.as_str());
    let call = Call::parse(request.method().as_str(), address)?;
    carry_out(service, caller, call, request.into_body(), || true).await
}

/// Reads the body and carries the call out. The answer ends as soon as `goes_on` says no;
/// it is asked before each part, and dropped when the call has ended.
pub(crate) async fn carry_out(
    service: Arc<Service>,
    caller: Caller,
    call: Call,
    body: Incoming,
    goes_on: impl Fn() -> bool + Send + 'static,
) -> Result<Response<Answer>, Failure> {
    let kind = match call {
        Call::Config => "application/toml",
        Call::Metrics => "text/plain; version=0.0.4",
        Call::DebugReport => "text/plain; charset=utf-8",
        Call::Backup => "application/octet-stream",
        Call::Queries(_) | Call::Audit { .. } => "application/x-ndjson",
        _ => "application/json",
    };
    let late = |_| Failure::new(408, "the request did not arrive completely");
    let is_restore = call == Call::Restore;
    let (body, mut file) = if is_restore {
        (Vec::new(), Some(spool(service.clone(), body, call.longest_body()).await?))
    } else {
        (timeout(RECEIVE, collect(body, call.longest_body())).await.map_err(late)??, None)
    };
    // Holds the thread back when the client reads slowly.
    let (sender, mut parts) = mpsc::channel::<io::Result<Bytes>>(4);
    let running = tokio::task::spawn_blocking(move || {
        let mut has_begun = false;
        let mut send = |part: Vec<u8>| {
            // A restore ends all sessions, also that of whoever wants to know what came of it.
            has_begun = (is_restore || goes_on()) && sender.blocking_send(Ok(part.into())).is_ok();
            has_begun
        };
        let result = match &mut file {
            Some(file) => service.restore_from(&caller, file, &mut send),
            None => service.call(&caller, call, &body, &mut send),
        };
        if let (Err(failure), true) = (&result, has_begun) {
            // Breaks the connection. An answer that only stops would look like a complete one.
            let _ = sender.blocking_send(Err(io::Error::other(failure.error.clone())));
        }
        result
    });
    // An error comes before the first part, or cuts the answer off.
    if let Some(Ok(first)) = parts.recv().await {
        return Ok(respond(200, kind, Answer { first: Some(first), rest: Some(parts) }));
    }
    match running.await {
        Ok(Ok(())) => Ok(respond(200, kind, Answer { first: None, rest: None })),
        Ok(Err(failure)) => Err(failure),
        Err(_) => Err(Failure::new(500, "this call has failed because of an error in the program")),
    }
}

pub(crate) fn respond(status: u16, kind: &'static str, answer: Answer) -> Response<Answer> {
    let mut response = Response::new(answer);
    *response.status_mut() = hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    response.headers_mut().insert(header::CONTENT_TYPE, header::HeaderValue::from_static(kind));
    response
}

/// Writes a large body to a file that has no name any more, and so disappears by itself. The client may
/// take its time, but not stop.
async fn spool(service: Arc<Service>, mut body: Incoming, limit: usize) -> Result<File, Failure> {
    let (sender, mut parts) = mpsc::channel::<Bytes>(4);
    let writing = tokio::task::spawn_blocking(move || {
        let place = service.store().temporary()?;
        let path = place.path().join("upload");
        let wrong = |error| Failure::from(crate::store::Error::Io(path.clone(), error));
        let mut file = crate::backup::new_file(&path).map_err(wrong)?;
        while let Some(part) = parts.blocking_recv() {
            file.write_all(&part).map_err(wrong)?;
        }
        file.rewind().map_err(wrong)?;
        Ok::<_, Failure>(file)
    });
    let mut length = 0;
    loop {
        let next = timeout(RECEIVE, poll_fn(|context| Pin::new(&mut body).poll_frame(context))).await;
        let Some(frame) = next.map_err(|_| Failure::new(408, "the request did not arrive completely"))? else { break };
        let Ok(data) = frame.map_err(|error| Failure::new(400, error))?.into_data() else { continue };
        length += data.len();
        if length > limit {
            return Err(Failure::new(413, format!("more than {limit} bytes")));
        }
        if sender.send(data).await.is_err() {
            break;
        }
    }
    drop(sender);
    writing.await.map_err(|error| Failure::new(500, error))?
}

/// Reads a body, but no more than `limit` bytes.
pub(crate) async fn collect(mut body: Incoming, limit: usize) -> Result<Vec<u8>, Failure> {
    let mut content = Vec::new();
    while let Some(frame) = poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
        let frame = frame.map_err(|error| Failure::new(400, error))?;
        let Ok(data) = frame.into_data() else { continue };
        if content.len() + data.len() > limit {
            return Err(Failure::new(413, format!("more than {limit} bytes")));
        }
        content.extend(data);
    }
    Ok(content)
}

/// The body of an answer: parts as they come.
pub(crate) struct Answer {
    first: Option<Bytes>,
    rest: Option<mpsc::Receiver<io::Result<Bytes>>>,
}

impl Answer {
    pub(crate) fn new(content: Vec<u8>) -> Answer {
        Answer { first: Some(content.into()), rest: None }
    }

    /// Something that is part of the program.
    pub(crate) fn fixed(content: &'static [u8]) -> Answer {
        Answer { first: Some(Bytes::from_static(content)), rest: None }
    }
}

impl Body for Answer {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(mut self: Pin<&mut Self>, context: &mut Context) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        if let Some(first) = self.first.take().filter(|first| !first.is_empty()) {
            return Poll::Ready(Some(Ok(Frame::data(first))));
        }
        let Some(rest) = &mut self.rest else { return Poll::Ready(None) };
        loop {
            match std::task::ready!(rest.poll_recv(context)) {
                Some(Ok(part)) if part.is_empty() => {}
                part => return Poll::Ready(part.map(|part| part.map(Frame::data))),
            }
        }
    }

    /// The length, if everything is there already.
    fn size_hint(&self) -> SizeHint {
        match (&self.first, &self.rest) {
            (first, None) => SizeHint::with_exact(first.as_ref().map_or(0, |first| first.len() as u64)),
            _ => SizeHint::default(),
        }
    }
}

/// The clock of `tokio` for `hyper`.
pub(crate) struct Timer;

struct Sleep(Pin<Box<tokio::time::Sleep>>);

impl Future for Sleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context) -> Poll<()> {
        self.0.as_mut().poll(context)
    }
}

impl hyper::rt::Sleep for Sleep {}

impl hyper::rt::Timer for Timer {
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn hyper::rt::Sleep>> {
        Box::pin(Sleep(Box::pin(tokio::time::sleep(duration))))
    }

    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn hyper::rt::Sleep>> {
        Box::pin(Sleep(Box::pin(tokio::time::sleep_until(deadline.into()))))
    }
}

/// Reads something in a thread of its own, as fast as somebody takes it.
fn read_parts(mut input: Box<dyn Read + Send>) -> mpsc::Receiver<io::Result<Bytes>> {
    let (sender, parts) = mpsc::channel(4);
    std::thread::spawn(move || {
        loop {
            let mut part = Vec::with_capacity(PART);
            let part = match (&mut input).take(PART as u64).read_to_end(&mut part) {
                Ok(0) => return,
                Ok(_) => Ok(part.into()),
                Err(error) => Err(error),
            };
            if sender.blocking_send(part).is_err() {
                return;
            }
        }
    });
    parts
}

/// Sends a call to the socket of a running `control`, and hands on the answer in parts. `rest` follows
/// after the body, if it is too large for the memory. Returns `None` if nobody listens there; then nothing
/// of it was read.
pub fn request(
    socket: &Path,
    call: &Call,
    body: Vec<u8>,
    rest: Option<Box<dyn Read + Send>>,
    out: &mut dyn FnMut(Vec<u8>) -> bool,
) -> Option<Result<(), Failure>> {
    let broken = |error: &dyn std::fmt::Display| Failure::new(502, format!("{}: {error}", socket.display()));
    let stream = match crate::link::connect(socket) {
        Ok(stream) => stream?,
        Err(error) => return Some(Err(broken(&error))),
    };
    let exchange = async {
        stream.set_nonblocking(true).map_err(|error| broken(&error))?;
        let stream = UnixStream::from_std(stream).map_err(|error| broken(&error))?;
        let handshake = hyper::client::conn::http1::handshake(Io::new(stream));
        let (mut sender, connection) = handshake.await.map_err(|error| broken(&error))?;
        let connection = tokio::spawn(connection);
        let (method, address) = call.address();
        let request = Request::builder().method(method).uri(address).header(header::HOST, "localhost");
        let body = Answer { first: Some(body.into()), rest: rest.map(read_parts) };
        let request = request.body(body).map_err(|error| broken(&error))?;
        let mut response = sender.send_request(request).await.map_err(|error| broken(&error))?;
        if !response.status().is_success() {
            let status = response.status().as_u16();
            let text = collect(response.into_body(), MAX_ERROR).await?;
            let failure = serde_json::from_slice(&text).unwrap_or_else(|_| broken(&format!("status {status}")));
            return Err(Failure { status, ..failure });
        }
        let body = response.body_mut();
        while let Some(frame) = poll_fn(|context| Pin::new(&mut *body).poll_frame(context)).await {
            let frame = frame.map_err(|error| broken(&error))?;
            if let Ok(data) = frame.into_data()
                && !out(data.into())
            {
                break;
            }
        }
        connection.abort();
        Ok(())
    };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    Some(runtime.map_err(|error| broken(&error)).and_then(|runtime| runtime.block_on(exchange)))
}
