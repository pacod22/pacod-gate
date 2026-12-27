//! Sockets of the DNS server. Those for UDP receive and send several messages with one system call.
//!
//! On Linux with `recvmmsg` and `sendmmsg`. Other systems, for development only, handle one at a time.

use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

use libc::{c_int, c_void, cmsghdr, iovec, msghdr, sockaddr_in, sockaddr_in6, sockaddr_storage, socklen_t};

/// Most messages in one call.
pub const BATCH: usize = 32;
/// Longest message that is received; a longer one is dropped. No sensible query comes near it.
pub const RECEIVE: usize = 1536;
/// Longest message that is sent, so that no answer is split into fragments.
pub const SEND: usize = 1232;

/// Who has sent a message, and which own address it was sent to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// Address of the sender.
    pub remote: SocketAddr,
    /// Own address, so that the reply comes from the address that was asked.
    pub local: Option<IpAddr>,
    /// Number of the network interface; 0 if unknown.
    pub interface: u32,
}

/// Opens a non-blocking socket. Several sockets can have the same address; the system spreads
/// clients over them.
pub fn bind(address: SocketAddr) -> io::Result<UdpSocket> {
    let fd = open(address, libc::SOCK_DGRAM, |raw| {
        if address.is_ipv4() {
            set(raw, libc::IPPROTO_IP, libc::IP_PKTINFO, 1)?;
            // Ignores forged reports of a small packet size, which would cause fragments.
            #[cfg(target_os = "linux")]
            set(raw, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, libc::IP_PMTUDISC_OMIT)?;
        } else {
            set(raw, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)?;
            #[cfg(target_os = "linux")]
            set(raw, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER, libc::IPV6_PMTUDISC_OMIT)?;
        }
        Ok(())
    })?;
    Ok(fd.into())
}

/// Opens a non-blocking TCP listener that shares its address as [`bind`] does.
pub fn listen(address: SocketAddr) -> io::Result<TcpListener> {
    let fd = open(address, libc::SOCK_STREAM, |raw| set(raw, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1))?;
    // SAFETY: `fd` is open, and no pointers are passed.
    check(unsafe { libc::listen(fd.as_raw_fd(), 256) })?;
    Ok(fd.into())
}

fn open(address: SocketAddr, kind: c_int, options: impl FnOnce(RawFd) -> io::Result<()>) -> io::Result<OwnedFd> {
    let family = if address.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    // SAFETY: no pointers are passed.
    let fd = check(unsafe { libc::socket(family, kind, 0) })?;
    // SAFETY: `fd` was just opened and belongs to nobody else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let raw = fd.as_raw_fd();
    // SAFETY: `raw` is open; these commands take a number.
    unsafe {
        check(libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC))?;
        check(libc::fcntl(raw, libc::F_SETFL, libc::O_NONBLOCK))?;
    }
    set(raw, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
    if address.is_ipv6() {
        // IPv4 has its own socket.
        set(raw, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
    }
    options(raw)?;
    let (storage, length) = to_system(address);
    // SAFETY: `storage` holds a valid address of `length` bytes and lives during the call.
    check(unsafe { libc::bind(raw, ptr::from_ref(&storage).cast(), length) })?;
    Ok(fd)
}

/// Room for one round of messages.
pub struct Batch<const SIZE: usize> {
    buffers: Box<[[u8; SIZE]]>,
    lengths: [usize; BATCH],
    peers: [Option<Peer>; BATCH],
    count: usize,
}

/// Room for control data, aligned as `cmsghdr` needs it. Both address structures fit with reserve.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct Control([u8; 96]);

/// The structures that a system call needs for each message. They live only during the call.
struct Headers {
    names: [sockaddr_storage; BATCH],
    controls: [Control; BATCH],
    parts: [iovec; BATCH],
}

impl Headers {
    fn new() -> Headers {
        // SAFETY: plain C structures, for which all bits zero is a valid value.
        unsafe { Headers { names: zeroed(), controls: [Control([0; 96]); BATCH], parts: zeroed() } }
    }
}

impl<const SIZE: usize> Default for Batch<SIZE> {
    fn default() -> Self {
        Batch { buffers: vec![[0; SIZE]; BATCH].into(), lengths: [0; BATCH], peers: [None; BATCH], count: 0 }
    }
}

impl<const SIZE: usize> Batch<SIZE> {
    /// Number of messages.
    pub fn len(&self) -> usize {
        self.count
    }

    /// Whether there are no messages.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Whether [`Batch::push`] has no room left.
    pub fn is_full(&self) -> bool {
        self.count == BATCH
    }

    /// Forgets all messages.
    pub fn clear(&mut self) {
        self.count = 0;
    }

    /// The received messages. Those that were too long or have no usable sender are left out.
    pub fn messages(&self) -> impl Iterator<Item = (&[u8], Peer)> {
        (0..self.count).filter_map(|index| Some((&self.buffers[index][..self.lengths[index]], self.peers[index]?)))
    }

    /// Adds a message for `peer`. `write` fills the buffer and returns the length, or `None` for no
    /// message. Returns whether one was added.
    pub fn push(&mut self, peer: Peer, write: impl FnOnce(&mut [u8; SIZE]) -> Option<usize>) -> bool {
        let Some(buffer) = self.buffers.get_mut(self.count) else { return false };
        let Some(length) = write(buffer).filter(|&length| length <= SIZE) else { return false };
        self.lengths[self.count] = length;
        self.peers[self.count] = Some(peer);
        self.count += 1;
        true
    }

    /// Receives what is there, at most [`BATCH`] messages, in place of the earlier ones.
    pub fn receive(&mut self, socket: &impl AsFd) -> io::Result<()> {
        self.count = 0;
        let mut headers = Headers::new();
        for (part, buffer) in headers.parts.iter_mut().zip(&mut self.buffers) {
            *part = iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: SIZE };
        }
        let mut messages =
            messages(&mut headers, |_| (size_of::<sockaddr_storage>() as socklen_t, size_of::<Control>()));
        // SAFETY: each header points to a name, a control area and a buffer with exactly the sizes
        // given. All of them live until the end of this function, and nothing else uses them.
        let count = unsafe { receive_many(socket.as_fd().as_raw_fd(), &mut messages) }?;
        for (index, (header, length)) in messages[..count].iter().enumerate() {
            let cut = header.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0;
            self.lengths[index] = (*length).min(SIZE);
            // SAFETY: the system has filled `header`, and what it points to is still alive.
            self.peers[index] = if cut { None } else { unsafe { peer(header, &headers.names[index]) } };
        }
        self.count = count;
        Ok(())
    }

    /// Sends all messages and forgets them. A message that the system refuses is dropped, as any
    /// UDP message can be; the client asks again. Returns how many were sent.
    pub fn send(&mut self, socket: &impl AsFd) -> usize {
        let mut headers = Headers::new();
        let mut sizes = [(0, 0); BATCH];
        // One pass over all buffers: borrowing them again would make the earlier pointers invalid.
        for (index, buffer) in self.buffers.iter_mut().enumerate().take(self.count) {
            let Some(peer) = self.peers[index] else { continue };
            let (name, length) = to_system(peer.remote);
            headers.names[index] = name;
            headers.parts[index] = iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: self.lengths[index] };
            sizes[index] = (length, write_source(&mut headers.controls[index], &peer));
        }
        let mut messages = messages(&mut headers, |index| sizes[index]);
        let (mut at, mut sent) = (0, 0);
        while at < self.count {
            // SAFETY: as in `receive`; the first `count` headers were filled above.
            match unsafe { send_many(socket.as_fd().as_raw_fd(), &mut messages[at..self.count]) } {
                Ok(count) => {
                    at += count.max(1);
                    sent += count;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => at += 1,
            }
        }
        self.count = 0;
        sent
    }
}

/// One header per message with the length of its data, in the layout this program uses.
type Message = (msghdr, usize);

fn messages(headers: &mut Headers, sizes: impl Fn(usize) -> (socklen_t, usize)) -> [Message; BATCH] {
    // From here on only pointers made in this function are used until the call has ended.
    let names = headers.names.as_mut_ptr();
    let controls = headers.controls.as_mut_ptr();
    let parts = headers.parts.as_mut_ptr();
    std::array::from_fn(|index| {
        let (name, control) = sizes(index);
        // SAFETY: a plain C structure; on some systems it has private padding, so it is not built
        // field by field.
        let mut header: msghdr = unsafe { zeroed() };
        header.msg_name = names.wrapping_add(index).cast();
        header.msg_namelen = name;
        header.msg_iov = parts.wrapping_add(index);
        header.msg_iovlen = 1;
        header.msg_control = if control == 0 { ptr::null_mut() } else { controls.wrapping_add(index).cast() };
        header.msg_controllen = control as _;
        (header, 0)
    })
}

/// # Safety
/// Every pointer in `messages` must be valid for the size next to it.
#[cfg(target_os = "linux")]
unsafe fn receive_many(fd: RawFd, messages: &mut [Message; BATCH]) -> io::Result<usize> {
    let mut many = to_many(messages);
    // SAFETY: promised by the caller; `many` has `BATCH` entries.
    let count =
        check(unsafe { libc::recvmmsg(fd, many.as_mut_ptr(), BATCH as _, libc::MSG_DONTWAIT as _, ptr::null_mut()) })?;
    for (message, one) in messages.iter_mut().zip(&many) {
        *message = (one.msg_hdr, one.msg_len as usize);
    }
    Ok(count as usize)
}

/// # Safety
/// Every pointer in `messages` must be valid for the size next to it.
#[cfg(target_os = "linux")]
unsafe fn send_many(fd: RawFd, messages: &mut [Message]) -> io::Result<usize> {
    let mut many = to_many(messages);
    // SAFETY: promised by the caller; at most `BATCH` entries were copied.
    let count = check(unsafe {
        libc::sendmmsg(fd, many.as_mut_ptr(), messages.len().min(BATCH) as _, libc::MSG_DONTWAIT as _)
    })?;
    Ok(count as usize)
}

#[cfg(target_os = "linux")]
fn to_many(messages: &[Message]) -> [libc::mmsghdr; BATCH] {
    // SAFETY: a plain C structure, for which all bits zero is a valid value.
    let mut many: [libc::mmsghdr; BATCH] = unsafe { zeroed() };
    for (one, message) in many.iter_mut().zip(messages) {
        one.msg_hdr = message.0;
    }
    many
}

/// # Safety
/// Every pointer in `messages` must be valid for the size next to it.
#[cfg(not(target_os = "linux"))]
unsafe fn receive_many(fd: RawFd, messages: &mut [Message; BATCH]) -> io::Result<usize> {
    // SAFETY: promised by the caller.
    let length = unsafe { libc::recvmsg(fd, &mut messages[0].0, libc::MSG_DONTWAIT) };
    messages[0].1 = usize::try_from(length).map_err(|_| io::Error::last_os_error())?;
    Ok(1)
}

/// # Safety
/// Every pointer in `messages` must be valid for the size next to it.
#[cfg(not(target_os = "linux"))]
unsafe fn send_many(fd: RawFd, messages: &mut [Message]) -> io::Result<usize> {
    // SAFETY: promised by the caller.
    let length = unsafe { libc::sendmsg(fd, &messages[0].0, libc::MSG_DONTWAIT) };
    usize::try_from(length).map(|_| 1).map_err(|_| io::Error::last_os_error())
}

/// # Safety
/// `header` must have been filled by a receiving call, and its control area must still be alive.
unsafe fn peer(header: &msghdr, name: &sockaddr_storage) -> Option<Peer> {
    let mut peer = Peer { remote: from_system(name)?, local: None, interface: 0 };
    // SAFETY: the macros walk only through the control area that the system has filled. The data is
    // read unaligned, after its type was checked.
    unsafe {
        let mut control: *mut cmsghdr = libc::CMSG_FIRSTHDR(header);
        while !control.is_null() {
            let data = libc::CMSG_DATA(control);
            match ((*control).cmsg_level, (*control).cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                    let info = data.cast::<libc::in_pktinfo>().read_unaligned();
                    peer.local = Some(Ipv4Addr::from(u32::from_be(info.ipi_addr.s_addr)).into());
                    peer.interface = info.ipi_ifindex as u32;
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    let info = data.cast::<libc::in6_pktinfo>().read_unaligned();
                    peer.local = Some(Ipv6Addr::from(info.ipi6_addr.s6_addr).into());
                    peer.interface = info.ipi6_ifindex as u32;
                }
                _ => {}
            }
            control = libc::CMSG_NXTHDR(header, control);
        }
    }
    Some(peer)
}

/// Writes the address that a reply comes from. Returns the size of the control data.
fn write_source(control: &mut Control, peer: &Peer) -> usize {
    // SAFETY: both structures are plain C structures.
    let (mut v4, mut v6): (libc::in_pktinfo, libc::in6_pktinfo) = unsafe { (zeroed(), zeroed()) };
    match peer.local {
        Some(IpAddr::V4(address)) => {
            v4.ipi_spec_dst.s_addr = u32::from(address).to_be();
            write_control(control, libc::IPPROTO_IP, libc::IP_PKTINFO, v4)
        }
        Some(IpAddr::V6(address)) => {
            v6.ipi6_addr.s6_addr = address.octets();
            // A link-local address is valid only together with its interface.
            v6.ipi6_ifindex = if address.is_unicast_link_local() { peer.interface as _ } else { 0 };
            write_control(control, libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, v6)
        }
        None => 0,
    }
}

fn write_control<T: Copy>(control: &mut Control, level: c_int, kind: c_int, data: T) -> usize {
    let size = size_of::<T>() as u32;
    // SAFETY: these two only calculate sizes.
    let (space, length) = unsafe { (libc::CMSG_SPACE(size) as usize, libc::CMSG_LEN(size)) };
    assert!(space <= size_of::<Control>(), "the control area is too small");
    let header = ptr::from_mut(control).cast::<cmsghdr>();
    // SAFETY: the area is large enough (checked above) and aligned for `cmsghdr` (its type says so).
    unsafe {
        (*header).cmsg_level = level;
        (*header).cmsg_type = kind;
        (*header).cmsg_len = length as _;
        libc::CMSG_DATA(header).cast::<T>().write_unaligned(data);
    }
    space
}

fn to_system(address: SocketAddr) -> (sockaddr_storage, socklen_t) {
    // SAFETY: plain C structures. `sockaddr_storage` is large enough and aligned for both others.
    unsafe {
        let mut storage: sockaddr_storage = zeroed();
        match address {
            SocketAddr::V4(address) => {
                let place = &mut *ptr::from_mut(&mut storage).cast::<sockaddr_in>();
                place.sin_family = libc::AF_INET as _;
                place.sin_port = address.port().to_be();
                place.sin_addr.s_addr = u32::from(*address.ip()).to_be();
                (storage, size_of::<sockaddr_in>() as socklen_t)
            }
            SocketAddr::V6(address) => {
                let place = &mut *ptr::from_mut(&mut storage).cast::<sockaddr_in6>();
                place.sin6_family = libc::AF_INET6 as _;
                place.sin6_port = address.port().to_be();
                place.sin6_addr.s6_addr = address.ip().octets();
                place.sin6_flowinfo = address.flowinfo();
                place.sin6_scope_id = address.scope_id();
                (storage, size_of::<sockaddr_in6>() as socklen_t)
            }
        }
    }
}

fn from_system(storage: &sockaddr_storage) -> Option<SocketAddr> {
    let place = ptr::from_ref(storage);
    match c_int::from(storage.ss_family) {
        libc::AF_INET => {
            // SAFETY: the family says which structure it is; size and alignment as in `to_system`.
            let address = unsafe { &*place.cast::<sockaddr_in>() };
            let ip = Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr));
            Some(SocketAddrV4::new(ip, u16::from_be(address.sin_port)).into())
        }
        libc::AF_INET6 => {
            // SAFETY: as above.
            let address = unsafe { &*place.cast::<sockaddr_in6>() };
            let ip = Ipv6Addr::from(address.sin6_addr.s6_addr);
            let port = u16::from_be(address.sin6_port);
            Some(SocketAddrV6::new(ip, port, address.sin6_flowinfo, address.sin6_scope_id).into())
        }
        _ => None,
    }
}

fn set(fd: RawFd, level: c_int, name: c_int, value: c_int) -> io::Result<()> {
    let size = size_of::<c_int>() as socklen_t;
    // SAFETY: `value` lives during the call and has the size given.
    check(unsafe { libc::setsockopt(fd, level, name, ptr::from_ref(&value).cast::<c_void>(), size) }).map(drop)
}

fn check(result: c_int) -> io::Result<c_int> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}
