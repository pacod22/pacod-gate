//! DNS over TLS (RFC 7858): many queries at the same time over one connection, answers in any order.

use std::collections::HashMap;
use std::io;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, split};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use crate::link::{Failure, Stream};

/// Queries that wait to be sent.
const QUEUE: usize = 64;
/// With this many open queries, those that nobody waits for any more are removed.
const CROWDED: usize = 1024;
/// How long sending one query may take.
const SEND: Duration = Duration::from_secs(5);

struct Job {
    /// With the length in front.
    message: Vec<u8>,
    answer: oneshot::Sender<Vec<u8>>,
}

/// Ends when the last copy is dropped.
#[derive(Clone)]
pub(crate) struct Connection {
    jobs: mpsc::Sender<Job>,
}

impl Connection {
    pub(crate) fn new(stream: Stream) -> Connection {
        let (jobs, queue) = mpsc::channel(QUEUE);
        // Its error reaches everybody who waits, because their channels are closed.
        tokio::spawn(async move { drop(run(stream, queue).await) });
        Connection { jobs }
    }

    /// `message` starts with its length.
    pub(crate) async fn exchange(&self, message: &[u8]) -> Result<Vec<u8>, Failure> {
        let (sender, answer) = oneshot::channel();
        let job = Job { message: message.to_vec(), answer: sender };
        self.jobs.send(job).await.map_err(|_| Failure::Lost)?;
        answer.await.map_err(|_| Failure::Lost)
    }
}

async fn run(stream: Stream, mut queue: mpsc::Receiver<Job>) -> io::Result<()> {
    let (mut input, mut output) = split(stream);
    let open = Mutex::new(HashMap::<u16, oneshot::Sender<Vec<u8>>>::new());
    let send = async {
        let mut id = 0u16;
        while let Some(mut job) = queue.recv().await {
            {
                let mut open = open.lock().unwrap_or_else(PoisonError::into_inner);
                if open.len() >= CROWDED {
                    open.retain(|_, answer| !answer.is_closed());
                }
                if open.len() > usize::from(u16::MAX) / 2 {
                    return Err(io::ErrorKind::OutOfMemory.into());
                }
                while open.contains_key(&id) {
                    id = id.wrapping_add(1);
                }
                open.insert(id, job.answer);
            }
            job.message[2..4].copy_from_slice(&id.to_be_bytes());
            id = id.wrapping_add(1);
            let write = async {
                output.write_all(&job.message).await?;
                output.flush().await
            };
            timeout(SEND, write).await??;
        }
        output.shutdown().await
    };
    let receive = async {
        loop {
            let length = input.read_u16().await?;
            let mut answer = vec![0; length.into()];
            input.read_exact(&mut answer).await?;
            let id = answer.first_chunk().ok_or(io::ErrorKind::InvalidData)?;
            let asked = open.lock().unwrap_or_else(PoisonError::into_inner).remove(&u16::from_be_bytes(*id));
            if let Some(asked) = asked {
                // Perhaps nobody waits any more.
                let _ = asked.send(answer);
            }
        }
    };
    tokio::select! {
        result = send => result,
        result = receive => result,
    }
}
