use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use pacod_gate_sys::neighbour::{InterfaceName, Mac};
use pacod_gate_wire::Name;

/// What a blocked query gets as its answer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BlockAnswer {
    /// 0.0.0.0 or ::
    #[default]
    Null,
    /// The name exists, but has no such record.
    NoData,
    /// The name does not exist.
    NxDomain,
    /// Own addresses.
    Address(Ipv4Addr, Ipv6Addr),
    /// An own IPv4 address; no data for all other types.
    AddressV4(Ipv4Addr),
    /// Refused. For single rules.
    Refused,
    /// No answer at all. For single rules.
    Drop,
}

/// Whether a query may pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// It may.
    Allow,
    /// It gets a blocking answer.
    Block,
}

/// A client group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Group {
    /// Lists that allow names, one bit for each.
    pub allow: u64,
    /// Lists that block names, one bit for each.
    pub block: u64,
    /// What happens to names that no rule and no list mentions. `Block` makes the group strict.
    pub default: Action,
    /// The answer to blocked queries.
    pub answer: BlockAnswer,
}

/// What is known about a client.
#[derive(Clone, Copy, Debug)]
pub struct Client<'a> {
    /// Its address.
    pub address: IpAddr,
    /// The network interface it is reached through.
    pub interface: Option<InterfaceName>,
    /// Its MAC address, if it is in the same network.
    pub mac: Option<Mac>,
    /// Its host name.
    pub host: Option<&'a Name>,
}

impl From<IpAddr> for Client<'_> {
    fn from(address: IpAddr) -> Self {
        Client { address, interface: None, mac: None, host: None }
    }
}

/// An own rule for a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    /// The groups it applies to, one bit for each.
    pub groups: [u64; 4],
    /// What it does.
    pub action: Action,
    /// An answer other than that of the group.
    pub answer: Option<BlockAnswer>,
}

/// The query types a regular expression applies to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Types {
    /// At most 16 types. None, together with `except`, means every type.
    pub listed: Vec<u16>,
    /// All types but the listed ones.
    pub except: bool,
}

impl Types {
    /// Every type.
    pub fn all() -> Types {
        Types { listed: Vec::new(), except: true }
    }
}

/// What caused a decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// An own rule, by the order in which rules were added.
    Rule(u32),
    /// A list, by its number.
    List(u32),
    /// Neither: the default of the group.
    Default,
}

/// The decision for a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    /// Whether the query may pass.
    pub action: Action,
    /// Why.
    pub cause: Cause,
    /// The answer if it may not.
    pub answer: BlockAnswer,
}

impl BlockAnswer {
    /// Kind and addresses, 24 bytes.
    pub(crate) fn write(answer: Option<BlockAnswer>) -> [u8; 24] {
        let none = (Ipv4Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED);
        let (kind, (v4, v6)) = match answer {
            None => (0, none),
            Some(BlockAnswer::Null) => (1, none),
            Some(BlockAnswer::NoData) => (2, none),
            Some(BlockAnswer::NxDomain) => (3, none),
            Some(BlockAnswer::Address(v4, v6)) => (4, (v4, v6)),
            Some(BlockAnswer::AddressV4(v4)) => (5, (v4, none.1)),
            Some(BlockAnswer::Refused) => (6, none),
            Some(BlockAnswer::Drop) => (7, none),
        };
        let mut bytes = [0; 24];
        bytes[0] = kind;
        bytes[4..8].copy_from_slice(&v4.octets());
        bytes[8..].copy_from_slice(&v6.octets());
        bytes
    }

    pub(crate) fn read(bytes: &[u8]) -> Option<BlockAnswer> {
        let (v4, v6): ([u8; 4], [u8; 16]) = (*bytes.get(4..)?.first_chunk()?, *bytes.get(8..)?.first_chunk()?);
        match bytes[0] {
            1 => Some(BlockAnswer::Null),
            2 => Some(BlockAnswer::NoData),
            3 => Some(BlockAnswer::NxDomain),
            4 => Some(BlockAnswer::Address(v4.into(), v6.into())),
            5 => Some(BlockAnswer::AddressV4(v4.into())),
            6 => Some(BlockAnswer::Refused),
            7 => Some(BlockAnswer::Drop),
            _ => None,
        }
    }
}

/// An address as a number, with IPv4 inside IPv6, so that one table holds both.
pub(crate) fn number(address: IpAddr) -> u128 {
    match address.to_canonical() {
        IpAddr::V4(address) => address.to_ipv6_mapped().into(),
        IpAddr::V6(address) => address.into(),
    }
}
