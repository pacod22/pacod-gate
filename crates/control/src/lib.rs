//! Control process: API, users, alerts and synchronisation.
#![forbid(unsafe_code)]

mod alert;
mod answers;
mod api;
mod audit;
mod backup;
mod bundle;
mod call;
mod detect;
mod devices;
mod diff;
mod fetch;
mod hits;
mod host;
pub mod io;
mod link;
mod login;
mod makers;
mod net;
mod oidc;
mod report;
mod seal;
mod send;
mod service;
mod steer;
mod store;
mod tail;
mod time;
mod ui;
mod update;
mod watch;
mod web;

pub use alert::{Event, Message};
pub use answers::{
    Edited, Explained, ExplainedStep, Failure, Invited, Line, ListStatus, Reason, ReceiverState, Status, Tested,
    printable,
};
pub use api::{request, serve};
pub use audit::{Action, Actor, AuditError, Audited, Entry, MAX_ENTRIES, Shown};
#[cfg(fuzzing)]
pub use backup::fuzz_backup;
pub use backup::{
    ImportedLeases, MAX_BACKUP, MAX_LEASE_FILE, Origin, RESTORED_LEASES, Restored, Summary, backup_order,
    has_newer_lists, read_backup,
};
pub use bundle::FollowState;
#[cfg(fuzzing)]
pub use bundle::fuzz_bundle;
pub use call::{Call, Firewall, MAX_LINES, Search};
pub use detect::{Finding, Kind};
pub use devices::{Device, DeviceAddress, Overview};
pub use fetch::Marks;
pub use hits::{Hit, HitLog, MAX_HITS};
pub use host::Host;
pub use link::{
    Access, Activated, DhcpLease, DhcpLeases, DhcpRequest, DhcpState, GatewayRequest, GatewayState, Link, LinkError,
    MAX_LEASES, MAX_PAUSE, MAX_REQUEST, RangeIpv6, RangeState, RefusedHost, Request, State, Top, UpstreamState,
    is_running, listen,
};
pub use login::{Account, AppPassword, Caller, NewAppPassword, Role, fingerprint};
#[cfg(fuzzing)]
pub use makers::fuzz_makers;
pub use oidc::ask_provider;
#[cfg(fuzzing)]
pub use oidc::fuzz_provider;
pub use seal::{seal, unseal};
pub use send::send_messages;
pub use service::{APPROVED, Service};
pub use steer::{Answer, Found, MAX_ADDRESSES, MAX_ANSWER, MAX_QUESTION, Question};
pub use store::{Applied, Checked, Error, KEPT, RolledBack, Store};
pub use time::parts as date;
pub use update::{Attempts, Copy, Outcome, Updated, Updater, fetch_list, now, parse_list};
#[cfg(fuzzing)]
pub use web::fuzz_web;
