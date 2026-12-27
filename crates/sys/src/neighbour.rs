//! What the kernel knows about a client: MAC address and network interface.
//!
//! Two questions over netlink, each about one address. The kernel answers from its own tables and
//! sends nothing into the network. Systems other than Linux, for development only, know nothing.

use std::io;
use std::net::IpAddr;

/// A MAC address.
pub type Mac = [u8; 6];

/// Name of an interface, filled with zeros.
pub type InterfaceName = [u8; libc::IF_NAMESIZE];

/// A connection to the kernel.
#[derive(Debug)]
pub struct Neighbours {
    #[cfg(target_os = "linux")]
    netlink: linux::Netlink,
}

#[cfg(not(target_os = "linux"))]
impl Neighbours {
    /// Opens the connection.
    pub fn open() -> io::Result<Neighbours> {
        Ok(Neighbours {})
    }

    /// The MAC address of a neighbour on this interface, if it is known.
    pub fn mac(&mut self, _address: IpAddr, _interface: u32) -> Option<Mac> {
        None
    }

    /// The interface through which this address is reached.
    pub fn interface(&mut self, _address: IpAddr) -> Option<u32> {
        None
    }

    /// The name of the interface with this number.
    pub fn name(&self, number: u32) -> Option<InterfaceName> {
        let mut name = [0; libc::IF_NAMESIZE];
        // SAFETY: the buffer has the size that the function requires, and lives during the call.
        let result = unsafe { libc::if_indextoname(number, name.as_mut_ptr().cast()) };
        (!result.is_null()).then_some(name)
    }
}

#[cfg(target_os = "linux")]
impl Neighbours {
    /// Opens the connection.
    pub fn open() -> io::Result<Neighbours> {
        Ok(Neighbours { netlink: linux::Netlink::open()? })
    }

    /// The MAC address of a neighbour on this interface, if it is known.
    pub fn mac(&mut self, address: IpAddr, interface: u32) -> Option<Mac> {
        self.netlink.mac(address.to_canonical(), interface).ok().flatten()
    }

    /// The interface through which this address is reached.
    pub fn interface(&mut self, address: IpAddr) -> Option<u32> {
        self.netlink.interface(address.to_canonical()).ok().flatten()
    }

    /// The name of the interface with this number.
    ///
    /// The function of the C library would open a Unix socket, which the DNS process must not do.
    pub fn name(&self, number: u32) -> Option<InterfaceName> {
        self.netlink.name(number)
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::net::{IpAddr, Ipv6Addr};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::{InterfaceName, Mac};
    use crate::ipv6::Address;

    const HEADER: usize = 16;
    /// `struct ndmsg` and `struct rtmsg` have the same size.
    const BODY: usize = 12;
    /// `struct ifaddrmsg`.
    const ADDRESS: usize = 8;
    /// Most parts of an answer with addresses, and the size of the buffer for one. The kernel never sends
    /// larger ones.
    const PARTS: usize = 256;
    const PART: usize = 32 << 10;

    #[derive(Debug)]
    pub(crate) struct Netlink {
        socket: File,
        sequence: u32,
    }

    impl Netlink {
        pub(crate) fn open() -> io::Result<Netlink> {
            let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
            // SAFETY: no pointers are passed.
            let fd = unsafe { libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_ROUTE) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fd` was just opened and belongs to nobody else.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            Ok(Netlink { socket: fd.into(), sequence: 0 })
        }

        pub(super) fn mac(&mut self, address: IpAddr, interface: u32) -> io::Result<Option<Mac>> {
            let mut body = [0; BODY];
            body[0] = family(address);
            body[4..8].copy_from_slice(&interface.to_ne_bytes());
            let mut buffer = [0; 1024];
            let Some(answer) = self.ask(libc::RTM_GETNEIGH, body, libc::NDA_DST, address, &mut buffer)? else {
                return Ok(None);
            };
            let state = u16_at(answer, 8).unwrap_or(0);
            if state & (libc::NUD_FAILED | libc::NUD_INCOMPLETE) != 0 {
                return Ok(None);
            }
            Ok(attribute(answer, libc::NDA_LLADDR).and_then(|mac| mac.try_into().ok()))
        }

        pub(super) fn interface(&mut self, address: IpAddr) -> io::Result<Option<u32>> {
            let mut body = [0; BODY];
            body[0] = family(address);
            body[1] = if address.is_ipv4() { 32 } else { 128 };
            let mut buffer = [0; 1024];
            let answer = self.ask(libc::RTM_GETROUTE, body, libc::RTA_DST, address, &mut buffer)?;
            let number = answer.and_then(|answer| attribute(answer, libc::RTA_OIF)?.try_into().ok());
            Ok(number.map(u32::from_ne_bytes))
        }

        pub(super) fn name(&self, number: u32) -> Option<InterfaceName> {
            let index = libc::c_int::try_from(number).ok()?;
            let ifr_ifru = libc::__c_anonymous_ifr_ifru { ifru_ifindex: index };
            let mut request = libc::ifreq { ifr_name: [0; libc::IF_NAMESIZE], ifr_ifru };
            // SAFETY: `request` has the type that belongs to SIOCGIFNAME and lives during the call. The
            // kernel accepts this question on every kind of socket.
            let result =
                unsafe { libc::ioctl(self.socket.as_raw_fd(), libc::SIOCGIFNAME as libc::Ioctl, &raw mut request) };
            (result == 0).then(|| request.ifr_name.map(|byte| byte.to_ne_bytes()[0]))
        }

        /// The IPv6 addresses of an interface that can be used.
        pub(crate) fn addresses(&mut self, interface: u32) -> io::Result<Vec<Address>> {
            self.sequence = self.sequence.wrapping_add(1);
            let mut message = [0; HEADER + ADDRESS];
            message[..4].copy_from_slice(&((HEADER + ADDRESS) as u32).to_ne_bytes());
            message[4..6].copy_from_slice(&libc::RTM_GETADDR.to_ne_bytes());
            message[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
            message[8..12].copy_from_slice(&self.sequence.to_ne_bytes());
            message[HEADER] = libc::AF_INET6 as u8;
            self.socket.write_all(&message)?;
            let mut found = Vec::new();
            let mut buffer = vec![0; PART];
            for _ in 0..PARTS {
                let length = self.socket.read(&mut buffer)?;
                let mut rest = &buffer[..length];
                while let Some(size) = u32_at(rest, 0).map(|size| size as usize) {
                    let Some(one) = rest.get(..size).filter(|one| one.len() >= HEADER) else { break };
                    rest = rest.get(size.next_multiple_of(4)..).unwrap_or_default();
                    // What is left of an earlier question is skipped.
                    if u32_at(one, 8) != Some(self.sequence) {
                        continue;
                    }
                    // The addresses have changed meanwhile, and some could be missing.
                    if u16_at(one, 6).is_some_and(|flags| flags & libc::NLM_F_DUMP_INTR as u16 != 0) {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    match u16_at(one, 4).map(libc::c_int::from) {
                        Some(libc::NLMSG_DONE) => return Ok(found),
                        Some(libc::NLMSG_ERROR) => return Err(io::Error::other("the kernel refuses the question")),
                        _ => found.extend(address(&one[HEADER..], interface)),
                    }
                }
            }
            Err(io::Error::other("the answer of the kernel has no end"))
        }

        /// Asks one question. The kernel has answered by the time the question is written.
        fn ask<'a>(
            &mut self,
            kind: u16,
            body: [u8; BODY],
            attribute: u16,
            address: IpAddr,
            buffer: &'a mut [u8],
        ) -> io::Result<Option<&'a [u8]>> {
            let (octets, length) = match address {
                IpAddr::V4(address) => (address.to_ipv6_mapped().octets(), 4),
                IpAddr::V6(address) => (address.octets(), 16),
            };
            let octets = &octets[16 - length..];
            let total = HEADER + BODY + 4 + length;
            self.sequence = self.sequence.wrapping_add(1);
            let mut message = [0; HEADER + BODY + 4 + 16];
            message[..4].copy_from_slice(&(total as u32).to_ne_bytes());
            message[4..6].copy_from_slice(&kind.to_ne_bytes());
            message[6..8].copy_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
            message[8..12].copy_from_slice(&self.sequence.to_ne_bytes());
            message[HEADER..HEADER + BODY].copy_from_slice(&body);
            let at = HEADER + BODY;
            message[at..at + 2].copy_from_slice(&(4 + length as u16).to_ne_bytes());
            message[at + 2..at + 4].copy_from_slice(&attribute.to_ne_bytes());
            message[at + 4..total].copy_from_slice(octets);
            self.socket.write_all(&message[..total])?;
            // An answer to an earlier question, if one was left unread, is skipped.
            for _ in 0..4 {
                let length = self.socket.read(buffer)?;
                let answer = &buffer[..length];
                if answer.get(8..12) != Some(&self.sequence.to_ne_bytes()) {
                    continue;
                }
                let is_answer = u16_at(answer, 4)
                    == Some(if kind == libc::RTM_GETNEIGH { libc::RTM_NEWNEIGH } else { libc::RTM_NEWROUTE });
                // Anything else says that there is no such entry.
                return Ok(if is_answer { buffer.get(HEADER..length) } else { None });
            }
            Ok(None)
        }
    }

    fn family(address: IpAddr) -> u8 {
        if address.is_ipv4() { libc::AF_INET as u8 } else { libc::AF_INET6 as u8 }
    }

    fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
        bytes.get(at..)?.first_chunk().map(|bytes| u16::from_ne_bytes(*bytes))
    }

    fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
        bytes.get(at..)?.first_chunk().map(|bytes| u32::from_ne_bytes(*bytes))
    }

    /// One entry of the answer, if it belongs to the interface and can be used.
    fn address(entry: &[u8], interface: u32) -> Option<Address> {
        const UNUSABLE: u32 = libc::IFA_F_TENTATIVE | libc::IFA_F_DADFAILED | libc::IFA_F_TEMPORARY;
        if u32_at(entry, 4)? != interface || *entry.first()? != libc::AF_INET6 as u8 {
            return None;
        }
        let of = |wanted| attribute_after(entry, ADDRESS, wanted);
        let flags = of(libc::IFA_FLAGS).and_then(|flags| u32_at(flags, 0)).unwrap_or(u32::from(entry[2]));
        if flags & UNUSABLE != 0 {
            return None;
        }
        // With another end of a connection, `LOCAL` is the own address.
        let octets: [u8; 16] = of(libc::IFA_LOCAL).or_else(|| of(libc::IFA_ADDRESS))?.try_into().ok()?;
        let times = of(libc::IFA_CACHEINFO)?;
        Some(Address {
            address: Ipv6Addr::from(octets),
            prefix: entry[1],
            preferred: u32_at(times, 0)?,
            valid: u32_at(times, 4)?,
        })
    }

    /// The content of an attribute after the body.
    fn attribute(answer: &[u8], wanted: u16) -> Option<&[u8]> {
        attribute_after(answer, BODY, wanted)
    }

    fn attribute_after(answer: &[u8], body: usize, wanted: u16) -> Option<&[u8]> {
        let mut rest = answer.get(body..)?;
        loop {
            let length = usize::from(u16_at(rest, 0)?);
            if length < 4 {
                return None;
            }
            if u16_at(rest, 2)? == wanted {
                return rest.get(4..length);
            }
            rest = rest.get(length.next_multiple_of(4)..)?;
        }
    }
}
