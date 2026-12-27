//! Control process: API, users, alerts and synchronisation.
#![forbid(unsafe_code)]

mod store;

pub use store::{Applied, Checked, Error, KEPT, Store};
