//! Control process: API, users, alerts and synchronisation.
#![forbid(unsafe_code)]

mod alert;
mod answers;
mod api;
mod call;
mod detect;
mod fetch;
mod io;
mod link;
mod net;
mod send;
mod service;
mod store;
mod tail;
mod time;
mod update;
mod watch;

pub use alert::{Event, Message};
pub use answers::{
    Explained, ExplainedStep, Failure, Line, ListStatus, Reason, ReceiverState, Status, Tested, printable,
};
pub use api::{request, serve};
pub use call::{Call, MAX_LINES, Search};
pub use detect::{Finding, Kind};
pub use fetch::Marks;
pub use link::{
    Access, Activated, Link, LinkError, MAX_PAUSE, MAX_REQUEST, Request, State, Top, UpstreamState, is_running, listen,
};
pub use send::send_messages;
pub use service::{APPROVED, Service};
pub use store::{Applied, Checked, Error, KEPT, RolledBack, Store};
pub use time::parts as date;
pub use update::{Attempts, Copy, Outcome, Updated, Updater, fetch_list, now, parse_list};
