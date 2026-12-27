//! What a server for the settings of devices needs of IPv6: the addresses of an interface, and sockets for
//! router advertisements and DHCPv6. On Linux only, as in [`crate::packet`].

use std::io;
use std::net::{Ipv6Addr, UdpSocket};
use std::os::fd::AsFd;

/// An address of an interface that others can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    /// The address.
    pub address: Ipv6Addr,
    /// The length of the network prefix.
    pub prefix: u8,
    /// For how many seconds it is used for new connections; `u32::MAX`: without an end.
    pub preferred: u32,
    /// For how many seconds it exists.
    pub valid: u32,
}

/// Asks the kernel for addresses. Works also after [`crate::sandbox::enter`].
#[derive(Debug)]
pub struct Addresses {
    #[cfg(target_os = "linux")]
    netlink: crate::neighbour::linux::Netlink,
}

impl Addresses {
    /// Opens the connection to the kernel.
    pub fn open() -> io::Result<Addresses> {
        system::open()
    }

    /// The IPv6 addresses of an interface, without those that the kernel still checks or has refused, and
    /// without the temporary ones that hide a device.
    pub fn of(&mut self, interface: u32) -> io::Result<Vec<Address>> {
        system::of(self, interface)
    }
}

/// Receives the questions of devices for a router, and sends advertisements. Only on this interface.
/// The socket has the type for UDP because that is what can wait for it. Needs the right to use raw packets.
pub fn solicitations(name: &str, interface: u32) -> io::Result<UdpSocket> {
    system::solicitations(name, interface)
}

/// Receives what devices send to all DHCPv6 servers, only on this interface. Needs the right to use raw
/// packets, and low ports.
pub fn questions(name: &str, interface: u32, port: u16) -> io::Result<UdpSocket> {
    system::questions(name, interface, port)
}

/// Receives a message from [`solicitations`]: its length, who has sent it, and how many more routers could
/// have passed it on. Does not wait.
pub fn receive(socket: impl AsFd, buffer: &mut [u8]) -> io::Result<(usize, Ipv6Addr, u8)> {
    system::receive(socket.as_fd(), buffer)
}

#[cfg(not(target_os = "linux"))]
mod system {
    use std::os::fd::BorrowedFd;

    use super::{Address, Addresses, Ipv6Addr, UdpSocket, io};

    fn unsupported<T>() -> io::Result<T> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "DHCP works only on Linux"))
    }

    pub(super) fn open() -> io::Result<Addresses> {
        unsupported()
    }

    pub(super) fn of(_addresses: &mut Addresses, _interface: u32) -> io::Result<Vec<Address>> {
        unsupported()
    }

    pub(super) fn solicitations(_name: &str, _interface: u32) -> io::Result<UdpSocket> {
        unsupported()
    }

    pub(super) fn questions(_name: &str, _interface: u32, _port: u16) -> io::Result<UdpSocket> {
        unsupported()
    }

    pub(super) fn receive(_socket: BorrowedFd, _buffer: &mut [u8]) -> io::Result<(usize, Ipv6Addr, u8)> {
        unsupported()
    }
}

#[cfg(target_os = "linux")]
mod system {
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
    use std::ptr;

    use super::{Address, Addresses, Ipv6Addr, UdpSocket, io};
    use crate::neighbour::linux::Netlink;
    use crate::packet::system::{bind_to_device, check, socket};

    const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
    const ALL_SERVERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
    /// From `linux/icmpv6.h`: which kinds of messages the socket does not want, one bit each.
    const ICMPV6_FILTER: libc::c_int = 1;
    const SOLICITATION: usize = 133;

    pub(super) fn open() -> io::Result<Addresses> {
        Ok(Addresses { netlink: Netlink::open()? })
    }

    pub(super) fn of(addresses: &mut Addresses, interface: u32) -> io::Result<Vec<Address>> {
        addresses.netlink.addresses(interface)
    }

    pub(super) fn solicitations(name: &str, interface: u32) -> io::Result<UdpSocket> {
        // Without a kind of message that is wanted, nothing arrives before the socket is ready.
        let fd = socket(libc::AF_INET6, libc::SOCK_RAW, libc::IPPROTO_ICMPV6)?;
        set(&fd, libc::IPPROTO_ICMPV6, ICMPV6_FILTER, &[u32::MAX; 8])?;
        bind_to_device(&fd, name)?;
        join(&fd, interface, ALL_ROUTERS)?;
        // Devices believe only what no router has passed on.
        set(&fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, &255)?;
        set(&fd, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, &255)?;
        // This machine itself does not listen to its own advertisements.
        set(&fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP, &0)?;
        set(&fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF, &(interface as libc::c_int))?;
        set(&fd, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT, &1)?;
        let mut filter = [u32::MAX; 8];
        filter[SOLICITATION / 32] &= !(1 << (SOLICITATION % 32));
        set(&fd, libc::IPPROTO_ICMPV6, ICMPV6_FILTER, &filter)?;
        Ok(fd.into())
    }

    pub(super) fn questions(name: &str, interface: u32, port: u16) -> io::Result<UdpSocket> {
        let fd = socket(libc::AF_INET6, libc::SOCK_DGRAM, 0)?;
        bind_to_device(&fd, name)?;
        // One socket for each interface.
        set(&fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, &1)?;
        set(&fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, &1)?;
        join(&fd, interface, ALL_SERVERS)?;
        // SAFETY: a plain C structure, for which all bits zero is a valid value.
        let mut address: libc::sockaddr_in6 = unsafe { zeroed() };
        address.sin6_family = libc::AF_INET6 as _;
        address.sin6_port = port.to_be();
        // With this address, only what is sent to all servers arrives, as RFC 8415 (16) requires.
        address.sin6_addr.s6_addr = ALL_SERVERS.octets();
        address.sin6_scope_id = interface;
        // SAFETY: `address` lives during the call and has the size given.
        check(unsafe {
            let size = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            libc::bind(fd.as_raw_fd(), ptr::from_ref(&address).cast(), size)
        })?;
        Ok(fd.into())
    }

    fn join(fd: &OwnedFd, interface: u32, group: Ipv6Addr) -> io::Result<()> {
        let group = libc::in6_addr { s6_addr: group.octets() };
        let request = libc::ipv6_mreq { ipv6mr_multiaddr: group, ipv6mr_interface: interface };
        set(fd, libc::IPPROTO_IPV6, libc::IPV6_ADD_MEMBERSHIP, &request)
    }

    /// `T` must be the type that belongs to the option.
    fn set<T: Copy>(fd: &OwnedFd, level: libc::c_int, option: libc::c_int, value: &T) -> io::Result<()> {
        // SAFETY: `value` lives during the call and has the size given; the kernel only reads it.
        check(unsafe {
            let size = size_of::<T>() as libc::socklen_t;
            libc::setsockopt(fd.as_raw_fd(), level, option, ptr::from_ref(value).cast(), size)
        })
        .map(drop)
    }

    pub(super) fn receive(socket: BorrowedFd, buffer: &mut [u8]) -> io::Result<(usize, Ipv6Addr, u8)> {
        // Numbers of 8 bytes, because the kernel writes a structure with their alignment into it.
        let mut control = [0u64; 8];
        // SAFETY: a plain C structure, for which all bits zero is a valid value.
        let mut from: libc::sockaddr_in6 = unsafe { zeroed() };
        let mut part = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() };
        // SAFETY: as above; no address and no data.
        let mut message: libc::msghdr = unsafe { zeroed() };
        message.msg_name = ptr::from_mut(&mut from).cast();
        message.msg_namelen = size_of::<libc::sockaddr_in6>() as _;
        message.msg_iov = &raw mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = size_of_val(&control) as _;
        // SAFETY: all pointers in `message` belong to values that live during the call, with their sizes.
        let length = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, libc::MSG_DONTWAIT) };
        if length < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut hops = 0;
        // SAFETY: the kernel has filled `message`, whose control buffer is still there.
        let mut header = unsafe { libc::CMSG_FIRSTHDR(&raw const message) };
        while !header.is_null() {
            // SAFETY: the macro functions give only pointers to whole headers inside of the control buffer.
            let one = unsafe { header.read_unaligned() };
            // SAFETY: no memory is read.
            let least = unsafe { libc::CMSG_LEN(size_of::<libc::c_int>() as _) };
            if (one.cmsg_level, one.cmsg_type) == (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT)
                && one.cmsg_len as usize >= least as usize
            {
                // SAFETY: this kind of message contains a `c_int`, and its length says that it is there.
                hops = unsafe { libc::CMSG_DATA(header).cast::<libc::c_int>().read_unaligned() };
            }
            // SAFETY: as for the first one.
            header = unsafe { libc::CMSG_NXTHDR(&raw const message, header) };
        }
        Ok((length as usize, from.sin6_addr.s6_addr.into(), u8::try_from(hops).unwrap_or(0)))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn addresses_of_an_interface() {
        let mut addresses = Addresses::open().expect("a connection");
        // Interface 1 is `lo`. A container can be without IPv6.
        for _ in 0..3 {
            let found = addresses.of(1).expect("an answer");
            let is_right = |one: &Address| one.address == Ipv6Addr::LOCALHOST && one.prefix == 128;
            assert!(found.is_empty() || found.iter().any(is_right), "{found:?}");
            assert!(found.iter().all(|one| one.valid == u32::MAX));
        }
        assert_eq!(addresses.of(999_999).expect("an answer"), []);
    }
}
