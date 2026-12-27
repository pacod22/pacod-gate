//! Control process: API, users, alerts and synchronisation.
#![forbid(unsafe_code)]

mod answers;
mod api;
mod call;
mod fetch;
mod io;
mod link;
mod service;
mod store;
mod update;

pub use answers::{Explained, ExplainedStep, Failure, Line, ListStatus, Reason, Status, printable};
pub use api::{request, serve};
pub use call::{Call, MAX_LINES, Search};
pub use fetch::Marks;
pub use link::{
    Access, Activated, Link, LinkError, MAX_PAUSE, MAX_REQUEST, Request, State, Top, UpstreamState, is_running, listen,
};
pub use service::Service;
pub use store::{Applied, Checked, Error, KEPT, RolledBack, Store};
pub use update::{Attempts, Copy, Outcome, Updated, Updater, fetch_list, now, parse_list};
