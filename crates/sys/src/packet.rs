//! A network interface, and packets to devices that have no address yet. For DHCP, on Linux only; other
//! systems, for development, say that they cannot do it.

use std::io;
use std::net::{Ipv4Addr, UdpSocket};

use crate::neighbour::Mac;

/// What the kernel says about an interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interface {
    /// Its number.
    pub index: u32,
    /// Its MAC address.
    pub mac: Mac,
    /// Its first IPv4 address.
    pub address: Ipv4Addr,
    /// The length of the network prefix.
    pub prefix: u8,
    /// It has a connection, for example a cable.
    pub is_connected: bool,
}

/// Asks the kernel about interfaces. Works also after [`crate::sandbox::enter`].
#[derive(Debug)]
pub struct Interfaces(UdpSocket);

impl Interfaces {
    /// Opens a socket that is used only for questions.
    pub fn open() -> io::Result<Interfaces> {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map(Interfaces)
    }

    /// The interface with this name. An error if there is none, or if it has no IPv4 address.
    pub fn find(&self, name: &str) -> io::Result<Interface> {
        system::find(&self.0, name)
    }
}

/// Receives what devices send to a UDP port, only on this interface, also if it goes to everybody.
/// Needs the right to use raw packets, and low ports.
pub fn receiver(interface: &str, port: u16) -> io::Result<UdpSocket> {
    system::receiver(interface, port)
}

/// Receives all ARP messages of an interface: only the part after the header of Ethernet. The socket has
/// the type for UDP because that is what can wait for it; it can only receive. Needs the right to use raw
/// packets.
pub fn arp(interface: u32) -> io::Result<UdpSocket> {
    system::arp(interface)
}

/// Receives what DHCP servers send to devices, only on this interface: whole IPv4 packets. The filter of
/// the kernel leaves out everything else. The DHCP client of this machine goes on working. As for [`arp`],
/// the socket can only receive, and needs the right to use raw packets.
pub fn offers(interface: u32) -> io::Result<UdpSocket> {
    system::offers(interface)
}

/// What a packet contains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Content {
    /// IPv4, from its header on.
    Ipv4,
    /// An ARP message.
    Arp,
}

/// Sends packets to a MAC address. Receives nothing.
#[derive(Debug)]
pub struct Sender(#[allow(dead_code, reason = "only Linux uses it")] std::os::fd::OwnedFd);

impl Sender {
    /// Needs the right to use raw packets.
    pub fn open() -> io::Result<Sender> {
        system::open().map(Sender)
    }

    /// Sends a whole packet, without the header of Ethernet.
    pub fn send(&self, interface: u32, to: Mac, content: Content, packet: &[u8]) -> io::Result<()> {
        system::send(self, interface, to, content, packet)
    }
}

#[cfg(not(target_os = "linux"))]
mod system {
    use super::{Content, Interface, Mac, Sender, UdpSocket, io};

    fn unsupported<T>() -> io::Result<T> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "DHCP works only on Linux"))
    }

    pub(super) fn find(_socket: &UdpSocket, _name: &str) -> io::Result<Interface> {
        unsupported()
    }

    pub(super) fn receiver(_interface: &str, _port: u16) -> io::Result<UdpSocket> {
        unsupported()
    }

    pub(super) fn arp(_interface: u32) -> io::Result<UdpSocket> {
        unsupported()
    }

    pub(super) fn offers(_interface: u32) -> io::Result<UdpSocket> {
        unsupported()
    }

    pub(super) fn open() -> io::Result<std::os::fd::OwnedFd> {
        unsupported()
    }

    pub(super) fn send(
        _sender: &Sender,
        _interface: u32,
        _to: Mac,
        _content: Content,
        _packet: &[u8],
    ) -> io::Result<()> {
        unsupported()
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod system {
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::ptr;

    use super::{Content, Interface, Ipv4Addr, Mac, Sender, UdpSocket, io};

    pub(super) fn find(socket: &UdpSocket, name: &str) -> io::Result<Interface> {
        // SAFETY: `SIOCGIFINDEX` fills the number.
        let index = unsafe { ask(socket, name, libc::SIOCGIFINDEX as libc::Ioctl)?.ifru_ifindex };
        // SAFETY: `SIOCGIFHWADDR` fills an address, whose family says what it contains.
        let hardware = unsafe { ask(socket, name, libc::SIOCGIFHWADDR as libc::Ioctl)?.ifru_hwaddr };
        if hardware.sa_family != libc::ARPHRD_ETHER {
            return Err(io::Error::other(format!("{name} is not an Ethernet interface")));
        }
        // SAFETY: `SIOCGIFADDR` fills an address.
        let address = unsafe { ask(socket, name, libc::SIOCGIFADDR as libc::Ioctl)?.ifru_addr };
        // SAFETY: `SIOCGIFNETMASK` fills an address.
        let mask = unsafe { ask(socket, name, libc::SIOCGIFNETMASK as libc::Ioctl)?.ifru_netmask };
        let (Some(address), Some(mask)) = (ipv4(&address), ipv4(&mask)) else {
            return Err(io::Error::other(format!("{name} has no IPv4 address")));
        };
        // SAFETY: `SIOCGIFFLAGS` fills the flags.
        let flags = unsafe { ask(socket, name, libc::SIOCGIFFLAGS as libc::Ioctl)?.ifru_flags };
        let is_connected = libc::c_int::from(flags) & libc::IFF_RUNNING != 0;
        let mac = std::array::from_fn(|at| hardware.sa_data[at].to_ne_bytes()[0]);
        Ok(Interface { index: index as u32, mac, address, prefix: u32::from(mask).leading_ones() as u8, is_connected })
    }

    fn ask(socket: &UdpSocket, name: &str, what: libc::Ioctl) -> io::Result<libc::__c_anonymous_ifr_ifru> {
        // SAFETY: a plain C structure, for which all bits zero is a valid value.
        let mut request: libc::ifreq = unsafe { zeroed() };
        // One byte stays zero.
        if name.is_empty() || name.len() >= libc::IFNAMSIZ {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "this is no name of an interface"));
        }
        for (place, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
            *place = byte as libc::c_char;
        }
        // SAFETY: `request` has the type that belongs to these commands and lives during the call.
        check(unsafe { libc::ioctl(socket.as_raw_fd(), what, &raw mut request) })
            .map_err(|error| io::Error::new(error.kind(), format!("{name}: {error}")))?;
        Ok(request.ifr_ifru)
    }

    fn ipv4(address: &libc::sockaddr) -> Option<Ipv4Addr> {
        // The port comes first, then the address.
        let bytes: [u8; 4] = std::array::from_fn(|at| address.sa_data[2 + at].to_ne_bytes()[0]);
        (i32::from(address.sa_family) == libc::AF_INET).then(|| bytes.into())
    }

    pub(super) fn receiver(interface: &str, port: u16) -> io::Result<UdpSocket> {
        let fd = socket(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
        let raw = fd.as_raw_fd();
        bind_to_device(&fd, interface)?;
        // One socket for each interface.
        let on: libc::c_int = 1;
        // SAFETY: `on` lives during the call and has the size given.
        check(unsafe {
            let size = size_of::<libc::c_int>() as libc::socklen_t;
            libc::setsockopt(raw, libc::SOL_SOCKET, libc::SO_REUSEADDR, ptr::from_ref(&on).cast(), size)
        })?;
        // SAFETY: a plain C structure, for which all bits zero is a valid value: every address.
        let mut address: libc::sockaddr_in = unsafe { zeroed() };
        address.sin_family = libc::AF_INET as _;
        address.sin_port = port.to_be();
        // SAFETY: `address` lives during the call and has the size given.
        check(unsafe {
            let size = size_of::<libc::sockaddr_in>() as libc::socklen_t;
            libc::bind(raw, ptr::from_ref(&address).cast(), size)
        })?;
        Ok(fd.into())
    }

    /// The socket receives and sends only on this interface.
    pub(crate) fn bind_to_device(fd: &OwnedFd, interface: &str) -> io::Result<()> {
        // SAFETY: the pointer and the length belong to `interface`, which lives during the call.
        check(unsafe {
            let (name, length) = (interface.as_ptr().cast(), interface.len() as libc::socklen_t);
            libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_BINDTODEVICE, name, length)
        })
        .map(drop)
    }

    pub(super) fn arp(interface: u32) -> io::Result<UdpSocket> {
        // Without a protocol, nothing arrives before the socket belongs to the interface.
        let fd = socket(libc::AF_PACKET, libc::SOCK_DGRAM, 0)?;
        listen(&fd, interface, Content::Arp)?;
        Ok(fd.into())
    }

    /// What a DHCP server sends to a device: UDP from port 67 to port 68, not in parts. The packet begins
    /// with the header of IPv4. A program for the filter of the kernel (classic BPF); a jump counts from
    /// the line after it, and 0 at the end means: not this packet.
    const FROM_SERVERS: [(u32, u8, u8, u32); 9] = [
        (libc::BPF_LD | libc::BPF_B | libc::BPF_ABS, 0, 0, 9),
        (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 6, 17),
        (libc::BPF_LD | libc::BPF_H | libc::BPF_ABS, 0, 0, 6),
        (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K, 4, 0, 0x3fff),
        // The length of the header of IPv4.
        (libc::BPF_LDX | libc::BPF_B | libc::BPF_MSH, 0, 0, 0),
        // Both ports.
        (libc::BPF_LD | libc::BPF_W | libc::BPF_IND, 0, 0, 0),
        (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 1, 67 << 16 | 68),
        (libc::BPF_RET | libc::BPF_K, 0, 0, 0xffff),
        (libc::BPF_RET | libc::BPF_K, 0, 0, 0),
    ];

    pub(super) fn offers(interface: u32) -> io::Result<UdpSocket> {
        let fd = socket(libc::AF_PACKET, libc::SOCK_DGRAM, 0)?;
        let mut lines = FROM_SERVERS.map(|(code, jt, jf, k)| libc::sock_filter { code: code as u16, jt, jf, k });
        let program = libc::sock_fprog { len: lines.len() as u16, filter: lines.as_mut_ptr() };
        // Before the socket belongs to the interface, so nothing else ever arrives.
        // SAFETY: `program` and the lines to which it points live during the call, with the sizes given; the
        // kernel copies and checks them.
        check(unsafe {
            let size = size_of::<libc::sock_fprog>() as libc::socklen_t;
            let program = ptr::from_ref(&program).cast();
            libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, program, size)
        })?;
        listen(&fd, interface, Content::Ipv4)?;
        Ok(fd.into())
    }

    /// From now on, the socket receives these packets of the interface.
    fn listen(fd: &OwnedFd, interface: u32, content: Content) -> io::Result<()> {
        let address = place(interface, content);
        // SAFETY: `address` lives during the call and has the size given.
        check(unsafe {
            let size = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            libc::bind(fd.as_raw_fd(), ptr::from_ref(&address).cast(), size)
        })
        .map(drop)
    }

    /// An interface and the kind of packets.
    fn place(interface: u32, content: Content) -> libc::sockaddr_ll {
        // SAFETY: a plain C structure, for which all bits zero is a valid value.
        let mut address: libc::sockaddr_ll = unsafe { zeroed() };
        let protocol = match content {
            Content::Ipv4 => libc::ETH_P_IP,
            Content::Arp => libc::ETH_P_ARP,
        };
        address.sll_family = libc::AF_PACKET as _;
        address.sll_protocol = (protocol as u16).to_be();
        address.sll_ifindex = interface as _;
        address
    }

    pub(super) fn open() -> io::Result<OwnedFd> {
        // Without a protocol, it receives nothing.
        socket(libc::AF_PACKET, libc::SOCK_DGRAM, 0)
    }

    pub(crate) fn socket(family: libc::c_int, kind: libc::c_int, protocol: libc::c_int) -> io::Result<OwnedFd> {
        // SAFETY: no pointers are passed.
        let fd = check(unsafe { libc::socket(family, kind | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, protocol) })?;
        // SAFETY: `fd` was just opened and belongs to nobody else.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub(super) fn send(sender: &Sender, interface: u32, to: Mac, content: Content, packet: &[u8]) -> io::Result<()> {
        let mut address = place(interface, content);
        address.sll_halen = to.len() as _;
        address.sll_addr[..to.len()].copy_from_slice(&to);
        // SAFETY: both pointers and lengths belong to values that live during the call.
        let sent = unsafe {
            let size = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            let (address, content) = (ptr::from_ref(&address).cast(), packet.as_ptr().cast());
            libc::sendto(sender.0.as_raw_fd(), content, packet.len(), libc::MSG_NOSIGNAL, address, size)
        };
        if sent < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    pub(crate) fn check(result: libc::c_int) -> io::Result<libc::c_int> {
        if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn only_ethernet_counts() {
        let interfaces = Interfaces::open().expect("a socket");
        assert!(interfaces.find("lo").expect_err("no Ethernet").to_string().contains("not an Ethernet interface"));
        for wrong in ["", "nothing0", "a-name-that-is-too-long"] {
            assert!(interfaces.find(wrong).is_err(), "{wrong}");
        }
    }
}
