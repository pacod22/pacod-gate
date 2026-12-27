//! Control process: API, users, alerts and synchronisation.
#![forbid(unsafe_code)]

mod fetch;
mod io;
mod store;
mod update;

pub use fetch::Marks;
pub use store::{Applied, Checked, Error, KEPT, Store};
pub use update::{Attempts, Copy, Outcome, Updated, Updater, fetch_list, now, parse_list};
