//! Messages between the URL gateway and the DNS process: lines of JSON over one connection, which stays
//! open. While it is open, the DNS process leads clients to the gateway.
//!
//! The gateway has a socket of its own for this. So whoever takes it over can ask for names, but can
//! neither end the blocking nor change the version.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Longest message to the DNS process: the names of all hosts.
pub const MAX_QUESTION: usize = 128 << 10;
/// Longest message back.
pub const MAX_ANSWER: usize = 16 << 10;
/// Most addresses in an answer.
pub const MAX_ADDRESSES: usize = 32;

/// What the gateway says and asks.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "command", rename_all = "lowercase", deny_unknown_fields)]
pub enum Question {
    /// It has certificates for these hosts from now on. There is no answer.
    Hosts {
        /// With all names below them.
        hosts: Vec<String>,
    },
    /// Who is this client, and does the policy for domains block the host?
    Judge {
        /// Comes back with the answer.
        id: u64,
        /// The client.
        client: IpAddr,
        /// The host.
        host: String,
    },
    /// The real addresses of a host.
    Resolve {
        /// Comes back with the answer.
        id: u64,
        /// The client.
        client: IpAddr,
        /// The host.
        host: String,
        /// A rule allows it, whatever the policy for domains says.
        open: bool,
    },
}

impl Question {
    /// Reads a line.
    pub fn parse(line: &[u8]) -> Result<Question, String> {
        serde_json::from_slice(line).map_err(|error| error.to_string())
    }
}

/// What the DNS process answers.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    /// That of the question.
    pub id: u64,
    /// The answer, or why there is none.
    pub result: Result<Found, String>,
}

/// The content of an answer.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Found {
    /// To [`Question::Judge`].
    Client {
        /// The name of the group.
        group: String,
        /// The gateway may look at the addresses.
        inspects: bool,
        /// Nothing is blocked at the moment.
        paused: bool,
        /// Why the policy for domains blocks the host.
        blocked: Option<String>,
    },
    /// To [`Question::Resolve`].
    Addresses(Vec<IpAddr>),
}
