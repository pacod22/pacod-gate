//! The connection of the URL gateway. While it is open, clients are led to the gateway; otherwise the
//! fallback of each rule counts.

use std::collections::HashMap;
use std::net::IpAddr;
use std::os::unix::net::UnixListener as StdListener;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use pacod_gate_commands::Finished;
use pacod_gate_config::Config;
use pacod_gate_control::{Answer, Found, MAX_ADDRESSES, MAX_QUESTION, Question, Reason};
use pacod_gate_dns::{Served, Steering};
use pacod_gate_qlog::{Cause, Status};
use pacod_gate_wire::{Header, Name, Question as Asked, Records, qtype};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::OwnedWriteHalf;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::timeout;

use crate::dns::Role;

/// Questions at the same time.
const QUESTIONS: usize = 128;
/// How long the gateway may take to read an answer.
const PATIENCE: Duration = Duration::from_secs(5);
/// Most reasons that are kept as text.
const REASONS: usize = 256;

/// Why hosts are blocked, as text, for one version of the configuration.
#[derive(Default)]
pub(crate) struct Reasons {
    version: u64,
    known: HashMap<Cause, String>,
}

/// The hosts with rules for addresses. Missing if there are none, so that DNS has nothing to look at.
pub(crate) fn steering(config: &Config) -> Option<Arc<Steering>> {
    let (inspects, rules) = config.steering();
    if rules.is_empty() {
        return None;
    }
    let (v4, v6) = config.gateway.as_ref().map(|gateway| gateway.addresses()).unwrap_or_default();
    let mut steering = Steering::new(inspects, v4, v6);
    for rule in &rules {
        steering.add(rule.number, &rule.host, rule.below, rule.groups, rule.blocks);
    }
    for (host, below) in config.gateway.iter().flat_map(|gateway| gateway.exceptions()) {
        steering.except(&host, below);
    }
    Some(Arc::new(steering))
}

/// Serves one gateway after the other.
pub(crate) async fn serve(socket: StdListener, role: Rc<Role>) -> Finished {
    socket.set_nonblocking(true)?;
    let listener = UnixListener::from_std(socket)?;
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        // Whatever the reason: the end of the connection is the end of the steering.
        let problem = role.gateway(stream).await.err();
        role.serve(None);
        let why = problem.map(|error| format!(": {error}")).unwrap_or_default();
        eprintln!("pacod-gate dns: the URL gateway is gone{why}; the fallback of each rule counts");
    }
}

impl Role {
    async fn gateway(self: &Rc<Self>, stream: UnixStream) -> Result<(), Box<dyn std::error::Error>> {
        let (reader, writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        let writer = Rc::new(Mutex::new(writer));
        let places = Arc::new(Semaphore::new(QUESTIONS));
        let mut told = None;
        loop {
            let mut line = Vec::new();
            (&mut reader).take(MAX_QUESTION as u64 + 1).read_until(b'\n', &mut line).await?;
            if line.is_empty() {
                return Ok(());
            }
            if line.pop() != Some(b'\n') {
                return Err("it has sent a message that is too long or not complete".into());
            }
            let question = Question::parse(&line)?;
            if let Question::Hosts { hosts } = &question {
                if told != Some(hosts.len()) {
                    eprintln!("pacod-gate dns: the URL gateway serves {} hosts", hosts.len());
                }
                told = Some(hosts.len());
                self.serve(Some(Arc::new(Served::new(hosts.iter().map(String::as_str)))));
                continue;
            }
            let place = places.clone().acquire_owned().await?;
            let (role, writer) = (self.clone(), writer.clone());
            tokio::task::spawn_local(async move {
                let answer = match question {
                    Question::Hosts { .. } => return,
                    Question::Judge { id, client, host } => Answer { id, result: role.judge(client, &host) },
                    Question::Resolve { id, client, host, open } => {
                        Answer { id, result: role.resolve(client, &host, open).await }
                    }
                };
                send(&writer, &answer).await;
                drop(place);
            });
        }
    }

    fn judge(&self, client: IpAddr, host: &str) -> Result<Found, String> {
        let name = Name::from_text(host).map_err(|_| "this is not a name")?;
        let found = self.handle.judge(&name, client).map_err(|error| error.to_string())?;
        // Both change together, in this thread.
        let group = self.groups.borrow().get(usize::from(found.group)).cloned().ok_or("the group is unknown")?;
        let blocked = found.blocked.map(|cause| self.reason(found.version, cause));
        Ok(Found::Client { group, inspects: found.inspects, paused: found.paused, blocked })
    }

    /// Reading the configuration takes a moment, so only once for every reason.
    fn reason(&self, version: u64, cause: Cause) -> String {
        let mut reasons = self.reasons.borrow_mut();
        if reasons.version != version || reasons.known.len() >= REASONS {
            *reasons = Reasons { version, ..Reasons::default() };
        }
        let text = || {
            let config = self.store.version(version).ok().map(|(config, _)| config);
            Reason::new(cause, config.as_ref()).to_string()
        };
        reasons.known.entry(cause).or_insert_with(text).clone()
    }

    async fn resolve(&self, client: IpAddr, host: &str, open: bool) -> Result<Found, String> {
        let name = Name::from_text(host).map_err(|_| "this is not a name")?;
        let ask = async |qtype| self.handle.real(&name, qtype, client, open).await;
        let (v4, v6) = tokio::join!(ask(qtype::A), ask(qtype::AAAA));
        let answers = [v4, v6].map(|answer| answer.map_err(|error| error.to_string()));
        let mut found = Vec::new();
        let mut problem = None;
        for answer in &answers {
            match answer {
                Ok(answer) if answer.status == Status::Blocked => {
                    return Err(format!(
                        "The network does not allow it: {}.",
                        self.reason(answer.version, answer.cause)
                    ));
                }
                Ok(answer) if answer.status == Status::Failed => problem = Some("The name cannot be resolved now."),
                Ok(answer) => found.extend(addresses(&answer.answer)),
                Err(error) => problem = Some(error),
            }
        }
        found.truncate(MAX_ADDRESSES);
        match problem {
            _ if !found.is_empty() => Ok(Found::Addresses(found)),
            Some(problem) => Err(problem.into()),
            None => Err("The host does not exist, or has no address.".into()),
        }
    }
}

async fn send(writer: &Mutex<OwnedWriteHalf>, answer: &Answer) {
    let Ok(mut line) = serde_json::to_vec(answer) else { return };
    line.push(b'\n');
    let mut writer = writer.lock().await;
    if !matches!(timeout(PATIENCE, writer.write_all(&line)).await, Ok(Ok(()))) {
        // Half a line may be there, so nothing after it could be read. The gateway starts again.
        let _ = writer.shutdown().await;
    }
}

fn addresses(message: &[u8]) -> Vec<IpAddr> {
    let (Ok(header), Ok(question)) = (Header::parse(message), Asked::parse(message)) else { return Vec::new() };
    let records = Records::new(message, question.end, header.counts[1].into()).flatten();
    let address = |record: pacod_gate_wire::Record| {
        let data = &message[record.data.clone()];
        match record.rtype {
            qtype::A => <[u8; 4]>::try_from(data).ok().map(IpAddr::from),
            qtype::AAAA => <[u8; 16]>::try_from(data).ok().map(IpAddr::from),
            _ => None,
        }
    };
    records.filter_map(address).collect()
}
