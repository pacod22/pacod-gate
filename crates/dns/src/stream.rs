//! DNS over a stream: TCP, and TLS (RFC 7766 and 7858). Queries are answered side by side, each as
//! soon as its answer is there.

use std::io;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, WriteHalf, split};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::spawn_local;
use tokio::time::timeout;

use crate::server::{Origin, Place, Worker};

/// Queries of one connection that wait for other servers. Further ones are read later.
const WAITING: usize = 32;

/// The way back. It lives, and the connection counts, until the last answer is sent.
struct Back<S> {
    stream: Mutex<WriteHalf<S>>,
    _place: Place,
}

impl<S: AsyncRead + AsyncWrite> Back<S> {
    async fn send(&self, answer: &[u8], patience: Duration) -> io::Result<()> {
        let length = u16::try_from(answer.len()).map_err(io::Error::other)?;
        let message = [&length.to_be_bytes()[..], answer].concat();
        timeout(patience, async {
            let mut stream = self.stream.lock().await;
            stream.write_all(&message).await?;
            stream.flush().await
        })
        .await?
    }
}

/// Runs until the client ends the connection, is quiet for longer than `patience`, or does not take
/// its answers. Errors concern only this client, and it notices them itself.
pub(crate) async fn serve<S>(
    worker: Rc<Worker>,
    stream: S,
    origin: Origin,
    place: Place,
    patience: Duration,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + 'static,
{
    let (mut stream, back) = split(stream);
    let back = Rc::new(Back { stream: Mutex::new(back), _place: place });
    let waiting = Arc::new(Semaphore::new(WAITING));
    loop {
        // Grows with the message, so that a quiet connection costs little.
        let mut request = Vec::new();
        timeout(patience, async {
            let length = stream.read_u16().await?;
            request.resize(length.into(), 0);
            stream.read_exact(&mut request).await
        })
        .await??;
        match worker.at_once(&request, &origin) {
            Ok(Some(answer)) => back.send(&answer, patience).await?,
            // Only this query gets no answer. Others may.
            Ok(None) => {}
            Err(later) => {
                let permit = waiting.clone().acquire_owned().await.map_err(io::Error::other)?;
                let (worker, back) = (worker.clone(), back.clone());
                spawn_local(async move {
                    let _permit = permit;
                    if let Some(answer) = worker.later(&request, &origin, later).await {
                        let _ = back.send(&answer, patience).await;
                    }
                });
            }
        }
    }
}
