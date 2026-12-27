//! The IPv6 part of the role `dhcp`: advertisements and answers without addresses. Its errors never
//! concern IPv4.

use std::cell::{Cell, RefCell};
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::{Ipv6Addr, SocketAddr, UdpSocket as StdSocket};
use std::time::{Duration, Instant};

use pacod_gate_config::Range;
use pacod_gate_control::RangeIpv6;
use pacod_gate_dhcp::Mac;
use pacod_gate_dhcp::advert::{Advert, MAX_SOLICITATION, Prefix, Prefixes, Timer, is_solicitation};
use pacod_gate_dhcp::stateless::{CLIENT_PORT, MAX_QUESTION, SERVER_PORT, answer};
use pacod_gate_sys::ipv6::{self, Address};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::time::sleep_until;

const ALL_DEVICES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
/// Without anything to say. Every change wakes the task up before.
const LONG: Duration = Duration::from_secs(3600);
/// After an error of a socket, for example while the interface is down.
const REST: Duration = Duration::from_secs(1);
/// Answers per second to questions for settings. More are left out; devices ask again.
const ANSWERS: u32 = 200;

/// The sockets of an interface, opened before the process gives up its rights.
pub(crate) struct Sockets {
    solicitations: StdSocket,
    questions: StdSocket,
}

impl Sockets {
    pub(crate) fn open(name: &str, interface: u32) -> io::Result<Sockets> {
        let solicitations = ipv6::solicitations(name, interface)?;
        Ok(Sockets { solicitations, questions: ipv6::questions(name, interface, SERVER_PORT)? })
    }
}

/// What devices behind the interface are told.
struct Told {
    mac: Mac,
    dns: Vec<Ipv6Addr>,
    domain: Option<String>,
    prefixes: Vec<Prefix>,
}

pub(crate) struct Six {
    interface: u32,
    solicitations: UdpSocket,
    questions: UdpSocket,
    start: Instant,
    /// Nothing: IPv6 is off, or the interface has no address yet.
    told: RefCell<Option<Told>>,
    prefixes: RefCell<Prefixes>,
    timer: RefCell<Timer>,
    problem: RefCell<Option<String>>,
    change: Notify,
    random: RandomState,
    count: Cell<u64>,
}

impl Six {
    pub(crate) fn new(sockets: Sockets, interface: u32) -> io::Result<Six> {
        Ok(Six {
            interface,
            solicitations: UdpSocket::from_std(sockets.solicitations)?,
            questions: UdpSocket::from_std(sockets.questions)?,
            start: Instant::now(),
            told: RefCell::default(),
            prefixes: RefCell::default(),
            timer: RefCell::new(Timer::new(0)),
            problem: RefCell::default(),
            change: Notify::new(),
            random: RandomState::new(),
            count: Cell::new(0),
        })
    }

    /// Milliseconds since the start.
    fn time(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    /// Only so that many machines do not speak at the same moment.
    fn random(&self) -> u64 {
        self.count.set(self.count.get() + 1);
        self.random.hash_one(self.count.get())
    }

    /// Brings everything in line with the configuration and with the addresses of the interface.
    pub(crate) fn settle(&self, range: &Range, mac: Mac, addresses: &[Address], now: i64) {
        let is_link_local = |one: &&Address| one.address.is_unicast_link_local();
        let Some(own) = addresses.iter().find(is_link_local) else {
            self.problem.replace(Some("the interface has no IPv6 address".into()));
            self.told.replace(None);
            return;
        };
        let is_usable = |one: &&Address| {
            one.prefix == 64 && !is_link_local(one) && !one.address.is_loopback() && !one.address.is_multicast()
        };
        let present = addresses.iter().filter(is_usable).map(|one| Prefix::of(one.address, one.preferred, one.valid));
        let (prefixes, has_changed) = self.prefixes.borrow_mut().update(present, now);
        let dns = range.dns6.clone().unwrap_or_else(|| vec![own.address]);
        let domain = range.domain.clone();
        let mut told = self.told.borrow_mut();
        let is_same = told.as_ref().is_some_and(|old| old.mac == mac && old.dns == dns && old.domain == domain);
        *told = Some(Told { mac, dns, domain, prefixes });
        if has_changed || !is_same {
            self.timer.borrow_mut().changed(self.time());
            self.change.notify_one();
        }
    }

    /// Devices shall not ask here any more.
    pub(crate) fn stop(&self) {
        self.problem.replace(None);
        if let Some(told) = self.told.take() {
            // If it is lost, they notice it after half an hour.
            let _ = self.send(&Told { prefixes: Vec::new(), ..told }, true);
        }
    }

    pub(crate) fn shift(&self, by: i64) {
        self.prefixes.borrow_mut().shift(by);
    }

    pub(crate) fn state(&self) -> RangeIpv6 {
        let told = self.told.borrow();
        let prefixes = told.iter().flat_map(|told| &told.prefixes).filter(|prefix| prefix.preferred > 0);
        RangeIpv6 {
            problem: self.problem.borrow().clone(),
            dns: told.as_ref().map(|told| told.dns.clone()).unwrap_or_default(),
            prefixes: prefixes.map(|prefix| prefix.prefix).collect(),
        }
    }

    fn send(&self, told: &Told, is_last: bool) -> io::Result<()> {
        let Told { mac, dns, domain, prefixes } = told;
        let message = Advert { mac: *mac, dns, domain: domain.as_deref(), prefixes, is_last }.write();
        self.solicitations.try_send_to(&message, self.place(ALL_DEVICES, 0)).map(drop)
    }

    fn place(&self, address: Ipv6Addr, port: u16) -> SocketAddr {
        std::net::SocketAddrV6::new(address, port, 0, self.interface).into()
    }

    /// Sends advertisements: from time to time, after a change, and to those who ask.
    pub(crate) async fn advertise(&self) {
        let mut buffer = [0; MAX_SOLICITATION + 1];
        loop {
            let next = if self.told.borrow().is_some() {
                self.start + Duration::from_millis(self.timer.borrow().next())
            } else {
                Instant::now() + LONG
            };
            tokio::select! {
                () = sleep_until(next.into()) => {
                    if let Some(told) = &*self.told.borrow() {
                        let error = self.send(told, false).err();
                        self.problem.replace(error.map(|error| format!("advertisements cannot be sent: {error}")));
                        self.timer.borrow_mut().sent(self.time(), self.random());
                    }
                }
                () = self.change.notified() => {}
                ready = self.solicitations.readable() => {
                    if ready.is_err() || !self.read(&mut buffer) {
                        tokio::time::sleep(REST).await;
                    }
                }
            }
            // The others too, also if somebody asks without end.
            tokio::task::yield_now().await;
        }
    }

    /// Reads one question. False: the socket has an error.
    fn read(&self, buffer: &mut [u8]) -> bool {
        let read = || ipv6::receive(&self.solicitations, buffer);
        match self.solicitations.try_io(Interest::READABLE, read) {
            Ok((length, from, hops)) => {
                if is_solicitation(&buffer[..length], from, hops) {
                    self.timer.borrow_mut().asked(self.time(), self.random());
                }
                true
            }
            Err(error) => error.kind() == io::ErrorKind::WouldBlock,
        }
    }

    /// Answers questions for settings.
    pub(crate) async fn answer(&self) {
        let mut buffer = [0; MAX_QUESTION + 1];
        let (mut second, mut count) = (0, 0);
        loop {
            let Ok((length, from)) = self.questions.recv_from(&mut buffer).await else {
                tokio::time::sleep(REST).await;
                continue;
            };
            let now = self.time() / 1000;
            if now != second {
                (second, count) = (now, 0);
            }
            count += 1;
            // Only neighbours have such an address, so nobody else can be flooded with answers.
            if let SocketAddr::V6(from) = from
                && from.ip().is_unicast_link_local()
                && count <= ANSWERS
                && let Some(told) = &*self.told.borrow()
                && let Some(reply) = answer(&buffer[..length], told.mac, &told.dns, told.domain.as_deref())
            {
                // A device that gets no answer asks again.
                let _ = self.questions.try_send_to(&reply, self.place(*from.ip(), CLIENT_PORT));
            }
            tokio::task::yield_now().await;
        }
    }
}
