//! Who gets which address. Knows no sockets, files or clocks: it gets messages and the time, and says what
//! is to be done.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::message::{Client, Kind, Mac, Message, Reply, label, option};

/// Seconds for which an offered address is kept for the device.
const OFFER: i64 = 60;
/// Seconds in which somebody has to say whether an address is in use. Only a fault takes this long.
const PROBE: i64 = 10;
/// Seconds for which an address is not used after somebody has found that another device has it.
const DECLINED: i64 = 600;
/// A lease that is renewed again within this time stays as it is, so that one device cannot make the disk
/// busy.
const SOON: u32 = 60;
/// How many new devices can come at once, and how many more in each second after that.
const BURST: i64 = 500;
const PER_SECOND: i64 = 1;
/// Most addresses in a range.
pub const MAX_RANGE: u32 = 65_536;

/// A device that always gets the same address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fixed {
    /// Its identifier, or its MAC address, which counts whatever identifier it sends.
    pub client: Client,
    /// The address. It can be outside of the range.
    pub address: Ipv4Addr,
    /// Its name.
    pub name: Option<String>,
}

/// One network with its range of addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// The own address in this network.
    pub server: Ipv4Addr,
    /// The length of the network prefix.
    pub prefix: u8,
    /// The first address for devices.
    pub first: Ipv4Addr,
    /// The last one.
    pub last: Ipv4Addr,
    /// The router. It is never given to a device.
    pub router: Option<Ipv4Addr>,
    /// DNS servers.
    pub dns: Vec<Ipv4Addr>,
    /// The domain in which devices search names.
    pub domain: Option<String>,
    /// Lease time in seconds.
    pub lease: u32,
    /// Only devices in `fixed` get an address.
    pub known_only: bool,
    /// Devices that ask for it get their address without an offer before (RFC 4039).
    pub rapid_commit: bool,
    /// No other server gives addresses in this network. Then a device that comes back with an address from
    /// a server before keeps it.
    pub alone: bool,
    /// Further options, for devices that ask for them. Each has at most 255 bytes.
    pub options: Vec<(u8, Vec<u8>)>,
    /// Devices with a fixed address.
    pub fixed: Vec<Fixed>,
}

impl Settings {
    fn mask(&self) -> u32 {
        u32::MAX.checked_shl(32 - u32::from(self.prefix)).unwrap_or(0)
    }

    fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.server) | !self.mask())
    }

    /// Whether an address is in this network.
    pub fn is_local(&self, address: Ipv4Addr) -> bool {
        u32::from(address) & self.mask() == u32::from(self.server) & self.mask()
    }

    /// Whether an address can belong to a device at all.
    fn is_usable(&self, address: Ipv4Addr) -> bool {
        self.is_local(address)
            && address != self.server
            && Some(address) != self.router
            && !self.dns.contains(&address)
            && address != self.broadcast()
            && u32::from(address) & !self.mask() != 0
    }

    /// What is wrong with it.
    pub fn check(&self) -> Result<(), &'static str> {
        let (first, last) = (u32::from(self.first), u32::from(self.last));
        if !(8..=30).contains(&self.prefix) {
            return Err("the network must have between 4 and 16 million addresses");
        }
        if !self.is_local(self.first) || !self.is_local(self.last) {
            return Err("the range is not in the network of the interface");
        }
        if self.router.is_some_and(|router| !self.is_local(router)) {
            return Err("the router is not in the network of the interface");
        }
        if first > last {
            return Err("the range ends before it begins");
        }
        if last - first >= MAX_RANGE {
            return Err("a range has at most 65536 addresses");
        }
        if self.lease < 120 {
            return Err("a lease must last at least 2 minutes");
        }
        if self.options.iter().any(|(_, value)| value.len() > 255) {
            return Err("an option has more than 255 bytes");
        }
        if self.fixed.iter().any(|fixed| !self.is_local(fixed.address)) {
            return Err("a fixed address is not in the network of the interface");
        }
        if self.fixed.iter().any(|fixed| !self.is_usable(fixed.address)) {
            return Err("a fixed address belongs to this machine, the router, a DNS server or the network itself");
        }
        Ok(())
    }
}

/// An address that belongs to a device for a time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    /// The address.
    pub address: Ipv4Addr,
    /// Who has it.
    pub client: Client,
    /// Its MAC address.
    pub mac: Mac,
    /// Until when, in seconds since 1970.
    pub until: i64,
    /// What the device calls itself, as a part of a DNS name.
    pub name: Option<String>,
}

/// Where an answer goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// To everybody in the network.
    Broadcast,
    /// To a device that does not have its address yet, so the system could not ask who has it.
    Direct(Mac, Ipv4Addr),
    /// To a device with an address, like any other packet.
    Address(Ipv4Addr),
}

/// What is to be done, in this order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Write this down for good. If that fails, the actions after it must not happen: a device must never
    /// use an address that a restart would give to another one.
    Store(Lease),
    /// Send an answer.
    Send(Target, Reply),
    /// Ask the network who has this address, and call [`Server::probed`] with the result.
    Probe(Ipv4Addr),
    /// Tell the administrator that this device has an address that it did not get here.
    Conflict(Ipv4Addr, Mac),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    /// Nobody knows yet whether it is free. The message gets its answer then.
    Probing(Box<Message>),
    /// Offered, not accepted yet.
    Offered,
    Leased,
    /// Somebody else uses it.
    Declined,
}

#[derive(Clone, Debug)]
struct Entry {
    client: Client,
    mac: Mac,
    until: i64,
    name: Option<String>,
    state: State,
    /// The address that the device still has while it is offered this one. Until it accepts, it can go on
    /// using the old one, so nobody else may get that.
    before: Option<Ipv4Addr>,
    /// The file knows this lease.
    is_stored: bool,
}

/// The addresses of one network. An entry stays after its time, so that a device that comes back gets the
/// same address; it goes when another device needs the address. So there are never more entries than
/// addresses.
#[derive(Debug)]
pub struct Server {
    settings: Settings,
    /// Fixed addresses, by device and by address.
    fixed: HashMap<Client, Ipv4Addr>,
    reserved: HashMap<Ipv4Addr, Client>,
    entries: HashMap<Ipv4Addr, Entry>,
    /// The address of each device: see [`Server::key`]. Its entry exists and is not `Declined`.
    clients: HashMap<Client, Ipv4Addr>,
    /// How many new devices may still come, and since when that is right.
    budget: i64,
    counted: i64,
    limited: Option<i64>,
}

impl Server {
    /// Starts with the leases from before.
    pub fn new(settings: Settings, leases: impl IntoIterator<Item = Lease>) -> Result<Server, &'static str> {
        settings.check()?;
        let mut server = Server {
            fixed: settings.fixed.iter().map(|fixed| (fixed.client.clone(), fixed.address)).collect(),
            reserved: settings.fixed.iter().map(|fixed| (fixed.address, fixed.client.clone())).collect(),
            entries: HashMap::new(),
            clients: HashMap::new(),
            budget: BURST,
            counted: 0,
            limited: None,
            settings,
        };
        if server.fixed.len() != server.settings.fixed.len() || server.reserved.len() != server.settings.fixed.len() {
            return Err("a device or an address has two fixed entries");
        }
        for Lease { address, client, mac, until, name } in leases {
            // Also one that the device could not get now: it uses the address until it asks again.
            if server.settings.is_usable(address) {
                server.set(
                    address,
                    Entry { client, mac, until, name, state: State::Leased, before: None, is_stored: true },
                );
            }
        }
        Ok(server)
    }

    /// How many addresses devices without a fixed one can have.
    pub fn size(&self) -> u32 {
        let all = u32::from(self.settings.first)..=u32::from(self.settings.last);
        all.filter(|number| self.is_common(Ipv4Addr::from(*number))).count() as u32
    }

    /// How many of them are not available.
    pub fn used(&self, now: i64) -> u32 {
        let is_used = |entry: &Entry| entry.until > now && matches!(entry.state, State::Leased | State::Declined);
        self.entries.iter().filter(|(address, entry)| is_used(entry) && self.is_common(**address)).count() as u32
    }

    /// Whether more new devices came in the last minute than are possible.
    pub fn is_limited(&self, now: i64) -> bool {
        self.limited.is_some_and(|last| (0..60).contains(&(now - last)))
    }

    /// The settings.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// All leases that count at this moment.
    pub fn leases(&self, now: i64) -> impl Iterator<Item = Lease> {
        let leased = move |entry: &Entry| entry.state == State::Leased && entry.until > now;
        self.entries.iter().filter(move |(_, entry)| leased(entry)).map(|(address, entry)| Lease {
            address: *address,
            client: entry.client.clone(),
            mac: entry.mac,
            until: entry.until,
            name: entry.name.clone(),
        })
    }

    /// Answers a message. `now` is in seconds since 1970.
    pub fn handle(&mut self, message: &Message, now: i64) -> Vec<Action> {
        match message.kind {
            Kind::Discover => self.discover(message, now),
            Kind::Request => self.request(message, now),
            Kind::Decline => self.decline(message, now),
            Kind::Release => self.release(message, now),
            Kind::Inform => self.inform(message),
            // Messages of servers.
            Kind::Offer | Kind::Ack | Kind::Nak => Vec::new(),
        }
    }

    /// The result of [`Action::Probe`]: who has the address, if anybody has.
    pub fn probed(&mut self, address: Ipv4Addr, by: Option<Mac>, now: i64) -> Vec<Action> {
        let Some(entry) = self.entries.get_mut(&address) else { return Vec::new() };
        let State::Probing(message) = &entry.state else { return Vec::new() };
        let message = message.clone();
        // The device itself may still use it.
        let Some(other) = by.filter(|mac| *mac != message.mac) else {
            if message.kind == Kind::Request {
                return self.lease(&message, address, now, false);
            }
            (entry.state, entry.until) = (State::Offered, now + OFFER);
            return self.offer(&message, address, now);
        };
        (entry.state, entry.until) = (State::Declined, now + DECLINED);
        let before = entry.before.take();
        self.go_back(&self.key(&message.client, message.mac), before);
        let mut actions = vec![Action::Conflict(address, other)];
        if message.kind == Kind::Request {
            // It does not have the address any more, and begins from the start.
            actions.extend(self.refuse(&message));
        } else {
            actions.extend(self.search(&message, now));
        }
        actions
    }

    /// [`Action::Store`] was not possible, so the device got no answer. The address stays taken, because the
    /// device can still have an earlier lease for it. When it asks again, this is another attempt.
    pub fn not_stored(&mut self, address: Ipv4Addr) {
        if let Some(entry) = self.entries.get_mut(&address) {
            entry.is_stored = false;
        }
    }

    /// The clock has been changed by so many seconds: all leases last as long as before.
    pub fn shift(&mut self, by: i64) {
        for entry in self.entries.values_mut() {
            entry.until = entry.until.saturating_add(by);
        }
        self.counted = self.counted.saturating_add(by);
        self.limited = self.limited.map(|last| last.saturating_add(by));
    }

    /// As what a device counts. A fixed entry with its MAC address is stronger than its identifier.
    fn key(&self, client: &Client, mac: Mac) -> Client {
        let mac = Client::Mac(mac);
        if !self.fixed.contains_key(client) && self.fixed.contains_key(&mac) { mac } else { client.clone() }
    }

    /// Whether an address is for devices without a fixed one.
    fn is_common(&self, address: Ipv4Addr) -> bool {
        (self.settings.first..=self.settings.last).contains(&address)
            && self.settings.is_usable(address)
            && !self.reserved.contains_key(&address)
    }

    /// Whether this device may have this address, if nobody else has it.
    fn may(&self, key: &Client, address: Ipv4Addr) -> bool {
        match self.reserved.get(&address) {
            Some(owner) => owner == key,
            None => self.is_common(address) && (!self.settings.known_only || self.fixed.contains_key(key)),
        }
    }

    fn is_free(&self, address: Ipv4Addr, now: i64) -> bool {
        self.entries.get(&address).is_none_or(|entry| entry.until <= now)
    }

    /// Whether a device should go on with this address: it may have it, and its fixed one is not a better
    /// choice now.
    fn suits(&self, key: &Client, address: Ipv4Addr, now: i64) -> bool {
        let is_better = |fixed: &Ipv4Addr| *fixed != address && self.is_free(*fixed, now);
        self.may(key, address) && !self.fixed.get(key).is_some_and(is_better)
    }

    fn is_known(&self, key: &Client) -> bool {
        self.clients.contains_key(key) || self.fixed.contains_key(key)
    }

    /// Counts a new device. False if there were too many: known ones still get their answers then.
    fn admit(&mut self, key: &Client, now: i64) -> bool {
        if self.is_known(key) {
            return true;
        }
        let gained = (now - self.counted).clamp(0, BURST) * PER_SECOND;
        self.budget = (self.budget + gained).min(BURST);
        self.counted = now;
        if self.budget == 0 {
            self.limited = Some(now);
            return false;
        }
        self.budget -= 1;
        true
    }

    fn discover(&mut self, message: &Message, now: i64) -> Vec<Action> {
        let key = self.key(&message.client, message.mac);
        // Those that get nothing do not count as new ones.
        if self.settings.known_only && !self.fixed.contains_key(&key) || !self.admit(&key, now) {
            return Vec::new();
        }
        self.search(message, now)
    }

    /// Finds an address: the one that the device has, or one about which the network is asked first.
    fn search(&mut self, message: &Message, now: i64) -> Vec<Action> {
        let key = self.key(&message.client, message.mac);
        let own = self.clients.get(&key).copied().filter(|own| self.suits(&key, *own, now));
        if let Some(own) = own
            && let Some(entry) = self.entries.get_mut(&own).filter(|entry| entry.until > now)
        {
            match &mut entry.state {
                State::Probing(waiting) => {
                    **waiting = message.clone();
                    return Vec::new();
                }
                State::Offered => entry.until = now + OFFER,
                // An offer never shortens a lease that the device still has.
                State::Leased | State::Declined => {}
            }
            return self.offer(message, own, now);
        }
        let Some(address) = own.or_else(|| self.choose(&key, message, now)) else { return Vec::new() };
        self.connect(address, message, now + PROBE, State::Probing(Box::new(message.clone())));
        vec![Action::Probe(address)]
    }

    /// An address for a device: its fixed one, the one that it wants, or the one that nobody has used for
    /// the longest time.
    fn choose(&self, key: &Client, message: &Message, now: i64) -> Option<Ipv4Addr> {
        let fixed = self.fixed.get(key).copied();
        let is_possible = |address: &Ipv4Addr| self.may(key, *address) && self.is_free(*address, now);
        if let Some(address) = [fixed, message.requested].into_iter().flatten().find(is_possible) {
            return Some(address);
        }
        if self.settings.known_only && fixed.is_none() {
            return None;
        }
        let mut oldest: Option<(i64, Ipv4Addr)> = None;
        for number in u32::from(self.settings.first)..=u32::from(self.settings.last) {
            let address = Ipv4Addr::from(number);
            if !self.is_common(address) {
                continue;
            }
            match self.entries.get(&address) {
                None => return Some(address),
                Some(entry) if entry.until <= now && oldest.is_none_or(|(until, _)| entry.until < until) => {
                    oldest = Some((entry.until, address));
                }
                Some(_) => {}
            }
        }
        oldest.map(|(_, address)| address)
    }

    /// The four forms of RFC 2131, section 4.3.2.
    fn request(&mut self, message: &Message, now: i64) -> Vec<Action> {
        let key = self.key(&message.client, message.mac);
        let own = self.clients.get(&key).copied();
        // Before the network has said that an address is free, nobody can choose it.
        let is_probing = |entry: &Entry| matches!(entry.state, State::Probing(_));
        let is_offered = own.is_some_and(|own| !self.entries.get(&own).is_some_and(is_probing));
        match (message.server, message.requested, message.current) {
            // The device has chosen a server.
            (Some(server), _, _) if server != self.settings.server => {
                self.forget_offer(&key);
                Vec::new()
            }
            (Some(_), Some(wanted), Ipv4Addr::UNSPECIFIED) => {
                if own == Some(wanted) && is_offered && self.may(&key, wanted) {
                    self.lease(message, wanted, now, false)
                } else {
                    self.refuse(message)
                }
            }
            // It has started again and still knows its address.
            (None, Some(wanted), Ipv4Addr::UNSPECIFIED) => match own {
                _ if !self.settings.is_local(wanted) => self.refuse(message),
                // The network is being asked about it.
                Some(own) if own == wanted && !is_offered => Vec::new(),
                Some(own) if own == wanted && is_offered && self.suits(&key, own, now) => {
                    self.lease(message, wanted, now, false)
                }
                Some(_) => self.refuse(message),
                // Its lease is from the server that was here before. It keeps the address if nobody else
                // has it.
                None if self.settings.alone
                    && self.suits(&key, wanted, now)
                    && self.is_free(wanted, now)
                    && self.admit(&key, now) =>
                {
                    self.connect(wanted, message, now + PROBE, State::Probing(Box::new(message.clone())));
                    vec![Action::Probe(wanted)]
                }
                // Another server may know it. If not, the device soon begins from the start.
                None => Vec::new(),
            },
            // It uses the address and wants to keep it.
            (None, None, current) if !current.is_unspecified() => {
                if !self.settings.is_local(current) {
                    return Vec::new();
                }
                let has_it = own == Some(current) && is_offered;
                let is_possible = has_it || self.is_free(current, now) || self.belongs(current, &key);
                if !is_possible || !self.suits(&key, current, now) {
                    self.refuse(message)
                } else if has_it || self.admit(&key, now) {
                    self.lease(message, current, now, false)
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }

    fn offer(&mut self, message: &Message, address: Ipv4Addr, now: i64) -> Vec<Action> {
        if self.settings.rapid_commit && message.rapid_commit {
            return self.lease(message, address, now, true);
        }
        vec![self.answer(message, Kind::Offer, address, self.settings.lease, false)]
    }

    fn lease(&mut self, message: &Message, address: Ipv4Addr, now: i64, rapid: bool) -> Vec<Action> {
        let lease = self.settings.lease;
        let until = now + i64::from(lease);
        let is_soon = |until_now: i64| (0..i64::from(SOON.min(lease / 8))).contains(&(until - until_now));
        // Its own entry: everybody else was refused before.
        let last = self.entries.get(&address).filter(|entry| entry.state == State::Leased && is_soon(entry.until));
        if let Some(entry) = last
            && entry.is_stored
            && entry.client == message.client
            && entry.mac == message.mac
        {
            return vec![self.answer(message, Kind::Ack, address, (entry.until - now) as u32, rapid)];
        }
        self.connect(address, message, until, State::Leased);
        vec![
            Action::Store(self.record(message, address, until)),
            self.answer(message, Kind::Ack, address, lease, rapid),
        ]
    }

    fn record(&self, message: &Message, address: Ipv4Addr, until: i64) -> Lease {
        let name = message.name.as_deref().and_then(label);
        Lease { address, client: message.client.clone(), mac: message.mac, until, name }
    }

    fn decline(&mut self, message: &Message, now: i64) -> Vec<Action> {
        let key = self.key(&message.client, message.mac);
        let own = self.clients.get(&key).copied();
        let is_own = own.is_some() && own == message.requested && message.server == Some(self.settings.server);
        let Some(address) = own.filter(|_| is_own) else { return Vec::new() };
        self.connect(address, message, now + DECLINED, State::Declined);
        // The device must get another one.
        self.clients.remove(&key);
        vec![Action::Store(self.record(message, address, now))]
    }

    fn release(&mut self, message: &Message, now: i64) -> Vec<Action> {
        let key = self.key(&message.client, message.mac);
        let own = self.clients.get(&key).copied().filter(|own| *own == message.current);
        let Some(entry) = own.and_then(|own| self.entries.get_mut(&own)) else { return Vec::new() };
        if entry.state != State::Leased || entry.until <= now {
            return Vec::new();
        }
        entry.until = now;
        vec![Action::Store(self.record(message, message.current, now))]
    }

    /// The device has an address from elsewhere and wants only the settings.
    fn inform(&self, message: &Message) -> Vec<Action> {
        if !self.settings.is_local(message.current) {
            return Vec::new();
        }
        let mut options = self.identity(message);
        options.extend(self.network());
        vec![self.send(message, Kind::Ack, Ipv4Addr::UNSPECIFIED, options)]
    }

    /// Connects a device with an address.
    fn connect(&mut self, address: Ipv4Addr, message: &Message, until: i64, state: State) {
        let Lease { client, mac, until, name, .. } = self.record(message, address, until);
        self.set(address, Entry { client, mac, until, name, state, before: None, is_stored: true });
    }

    /// Gives an address to a device. Whoever was connected with this address loses it, and the device loses
    /// its old one as soon as the new one is certain.
    fn set(&mut self, address: Ipv4Addr, mut entry: Entry) {
        let key = self.key(&entry.client, entry.mac);
        let mut before = None;
        if let Some(old) = self.clients.insert(key.clone(), address) {
            before = match self.entries.get(&old) {
                Some(last) if old != address && last.state == State::Leased => Some(old),
                Some(last) => last.before,
                None => None,
            };
            if old != address && before != Some(old) {
                self.entries.remove(&old);
            }
        }
        let before = before.filter(|before| *before != address && self.belongs(*before, &key));
        if entry.state == State::Leased {
            before.map(|before| self.entries.remove(&before));
        } else {
            entry.before = before;
        }
        if let Some(old) = self.entries.insert(address, entry) {
            let old = self.key(&old.client, old.mac);
            if old != key && self.clients.get(&old) == Some(&address) {
                self.clients.remove(&old);
            }
        }
    }

    /// Whether the lease for this address is one of this device.
    fn belongs(&self, address: Ipv4Addr, key: &Client) -> bool {
        let is_own = |entry: &Entry| entry.state == State::Leased && self.key(&entry.client, entry.mac) == *key;
        self.entries.get(&address).is_some_and(is_own)
    }

    /// The device does not get what it was offered: it still has the address from before, if there is one.
    fn go_back(&mut self, key: &Client, before: Option<Ipv4Addr>) {
        match before.filter(|before| self.belongs(*before, key)) {
            Some(before) => self.clients.insert(key.clone(), before),
            None => self.clients.remove(key),
        };
    }

    fn forget_offer(&mut self, key: &Client) {
        if let Some(address) = self.clients.get(key).copied()
            && let Some(entry) = self.entries.get(&address).filter(|entry| entry.state == State::Offered)
        {
            let before = entry.before;
            self.entries.remove(&address);
            self.go_back(key, before);
        }
    }

    fn answer(&self, message: &Message, kind: Kind, address: Ipv4Addr, lease: u32, rapid: bool) -> Action {
        let mut options = self.identity(message);
        // 7/8 without the danger of an overflow.
        for (number, seconds) in
            [(option::LEASE, lease), (option::RENEW, lease / 2), (option::REBIND, lease - lease / 8)]
        {
            options.push((number, seconds.to_be_bytes().into()));
        }
        if rapid {
            options.push((option::RAPID_COMMIT, Vec::new()));
        }
        options.extend(self.network());
        self.send(message, kind, address, options)
    }

    /// Always to everybody (RFC 2131, section 4.1): the device may have a wrong address.
    fn refuse(&self, message: &Message) -> Vec<Action> {
        let reply = Reply {
            kind: Kind::Nak,
            transaction: message.transaction,
            broadcast: true,
            current: Ipv4Addr::UNSPECIFIED,
            yours: Ipv4Addr::UNSPECIFIED,
            mac: message.mac,
            options: self.identity(message),
        };
        vec![Action::Send(Target::Broadcast, reply)]
    }

    /// Who answers, and to whom (RFC 6842).
    fn identity(&self, message: &Message) -> Vec<(u8, Vec<u8>)> {
        let mut options = vec![(option::SERVER, self.settings.server.octets().into())];
        if let Client::Id(id) = &message.client {
            options.push((option::CLIENT_ID, id.clone()));
        }
        options
    }

    fn network(&self) -> Vec<(u8, Vec<u8>)> {
        let settings = &self.settings;
        let mut options = vec![
            (option::MASK, settings.mask().to_be_bytes().into()),
            (option::BROADCAST, settings.broadcast().octets().into()),
        ];
        if let Some(router) = settings.router {
            options.push((option::ROUTER, router.octets().into()));
        }
        if !settings.dns.is_empty() {
            options.push((option::DNS, settings.dns.iter().flat_map(|server| server.octets()).collect()));
        }
        options
    }

    fn send(&self, message: &Message, kind: Kind, yours: Ipv4Addr, options: Vec<(u8, Vec<u8>)>) -> Action {
        let target = if !message.current.is_unspecified() {
            Target::Address(message.current)
        } else if message.broadcast {
            Target::Broadcast
        } else {
            Target::Direct(message.mac, yours)
        };
        let Message { transaction, broadcast, current, mac, .. } = *message;
        let mut reply = Reply { kind, transaction, broadcast, current, yours, mac, options };
        let domain = self.settings.domain.iter().map(|domain| (option::DOMAIN, domain.as_bytes().to_vec()));
        let more = self.settings.options.iter().filter(|(number, _)| message.wants(*number)).cloned();
        // The less important ones only as far as the device has room.
        for option in domain.chain(more) {
            if reply.length() + 2 + option.1.len() <= message.room {
                reply.options.push(option);
            }
        }
        Action::Send(target, reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::tests::request;

    const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 101);
    const NOW: i64 = 1_800_000_000;
    const DAY: i64 = 86_400;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, last)
    }

    fn settings() -> Settings {
        Settings {
            server: SERVER,
            prefix: 24,
            first: ip(100),
            last: ip(103),
            router: Some(ROUTER),
            dns: vec![SERVER],
            domain: Some("home.arpa".into()),
            lease: DAY as u32,
            known_only: false,
            rapid_commit: false,
            alone: true,
            options: Vec::new(),
            fixed: Vec::new(),
        }
    }

    fn fixed(device: u8, address: Ipv4Addr) -> Fixed {
        Fixed { client: Client::Mac(mac(device)), address, name: None }
    }

    fn server() -> Server {
        Server::new(settings(), []).expect("right settings")
    }

    fn mac(number: u8) -> Mac {
        [2, 0, 0, 0, 0, number]
    }

    fn message(kind: Kind, device: u8, options: &[(u8, Ipv4Addr)]) -> Message {
        let options: Vec<(u8, [u8; 4])> = options.iter().map(|(number, address)| (*number, address.octets())).collect();
        let options: Vec<(u8, &[u8])> = options.iter().map(|(number, value)| (*number, &value[..])).collect();
        Message::parse(&request(kind, mac(device), &options)).expect("valid")
    }

    fn uses(kind: Kind, device: u8, current: Ipv4Addr) -> Message {
        Message { current, ..message(kind, device, &[]) }
    }

    /// Kind and address of the only answer.
    fn answer(actions: &[Action]) -> Option<(Kind, Ipv4Addr)> {
        let mut answers = actions.iter().filter_map(|action| match action {
            Action::Send(_, reply) => Some((reply.kind, reply.yours)),
            _ => None,
        });
        let first = answers.next();
        assert_eq!(answers.next(), None);
        first
    }

    /// What the server does if nobody else in the network has an address.
    fn handle(server: &mut Server, message: &Message, now: i64) -> Vec<Action> {
        let actions = server.handle(message, now);
        match actions[..] {
            [Action::Probe(address)] => server.probed(address, None, now),
            _ => actions,
        }
    }

    fn discover(server: &mut Server, device: u8, now: i64) -> Option<Ipv4Addr> {
        let (kind, address) = answer(&handle(server, &message(Kind::Discover, device, &[]), now))?;
        assert_eq!(kind, Kind::Offer);
        Some(address)
    }

    fn choose(server: &mut Server, device: u8, address: Ipv4Addr, now: i64) -> Vec<Action> {
        let options = [(option::SERVER, SERVER), (option::REQUESTED, address)];
        server.handle(&message(Kind::Request, device, &options), now)
    }

    fn lease(server: &mut Server, device: u8, now: i64) -> Ipv4Addr {
        let address = discover(server, device, now).expect("an offer");
        assert_eq!(answer(&choose(server, device, address, now)), Some((Kind::Ack, address)));
        address
    }

    #[test]
    fn a_device_gets_an_address_and_all_settings() {
        let mut server = server();
        let actions = handle(&mut server, &message(Kind::Discover, 1, &[]), NOW);
        let [Action::Send(Target::Direct(to, address), offer)] = &actions[..] else { panic!("{actions:?}") };
        assert_eq!((*to, *address, offer.yours), (mac(1), ip(100), ip(100)));
        assert_eq!(server.leases(NOW).count(), 0, "an offer is no lease");

        let actions = choose(&mut server, 1, ip(100), NOW);
        // First stored, then answered.
        let [Action::Store(lease), Action::Send(_, ack)] = &actions[..] else { panic!("{actions:?}") };
        assert_eq!((lease.address, lease.until, ack.kind), (ip(100), NOW + DAY, Kind::Ack));
        assert!(server.leases(NOW).eq([lease.clone()]));
        let option = |number| ack.options.iter().find(|(other, _)| *other == number).map(|(_, value)| &value[..]);
        assert_eq!(option(option::MASK), Some(&[255, 255, 255, 0][..]));
        assert_eq!(option(option::BROADCAST), Some(&[192, 0, 2, 255][..]));
        assert_eq!(option(option::ROUTER), Some(&ROUTER.octets()[..]));
        assert_eq!(option(option::DNS), Some(&SERVER.octets()[..]));
        assert_eq!(option(option::SERVER), Some(&SERVER.octets()[..]));
        assert_eq!(option(option::DOMAIN), Some(&b"home.arpa"[..]));
        assert_eq!(option(option::LEASE), Some(&86_400u32.to_be_bytes()[..]));
        assert_eq!(option(option::RENEW), Some(&43_200u32.to_be_bytes()[..]));
        assert_eq!(option(option::REBIND), Some(&75_600u32.to_be_bytes()[..]));
    }

    #[test]
    fn answers_go_where_the_device_can_hear_them() {
        let mut server = server();
        let target = |actions: Vec<Action>| match actions.last() {
            Some(Action::Send(target, _)) => *target,
            other => panic!("{other:?}"),
        };
        let loud = Message { broadcast: true, ..message(Kind::Discover, 1, &[]) };
        assert_eq!(target(handle(&mut server, &loud, NOW)), Target::Broadcast);
        let address = lease(&mut server, 1, NOW);
        assert_eq!(target(server.handle(&uses(Kind::Request, 1, address), NOW)), Target::Address(address));
        assert_eq!(target(choose(&mut server, 1, ip(102), NOW)), Target::Broadcast, "a refusal");
        // RFC 6842.
        let id = Message { client: Client::Id(b"abc".into()), ..message(Kind::Discover, 1, &[]) };
        let actions = handle(&mut server, &id, NOW);
        let [Action::Send(_, offer)] = &actions[..] else { panic!("{actions:?}") };
        assert!(offer.options.contains(&(option::CLIENT_ID, b"abc".into())));
    }

    #[test]
    fn choosing_a_server() {
        let mut server = server();
        let offered = discover(&mut server, 1, NOW).expect("an offer");
        // Something else than what was offered.
        assert_eq!(answer(&choose(&mut server, 1, ip(103), NOW)), Some((Kind::Nak, [0; 4].into())));
        // Another server: silence, and the address is free again.
        let options = [(option::SERVER, ip(2)), (option::REQUESTED, ip(50))];
        assert_eq!(server.handle(&message(Kind::Request, 1, &options), NOW), []);
        assert_eq!(discover(&mut server, 2, NOW), Some(offered));
        // Nobody was offered anything.
        assert_eq!(answer(&choose(&mut server, 3, ip(103), NOW)), Some((Kind::Nak, [0; 4].into())));
    }

    #[test]
    fn starting_again_with_a_known_address() {
        let mut server = server();
        let address = lease(&mut server, 1, NOW);
        let again = |device, address| message(Kind::Request, device, &[(option::REQUESTED, address)]);
        assert_eq!(answer(&server.handle(&again(1, address), NOW + 5)), Some((Kind::Ack, address)));
        assert_eq!(answer(&server.handle(&again(1, ip(103)), NOW)), Some((Kind::Nak, [0; 4].into())));
        // From another network: whoever it is.
        assert_eq!(answer(&server.handle(&again(9, [10, 0, 0, 5].into()), NOW)), Some((Kind::Nak, [0; 4].into())));
        // Another server may know this one.
        server.settings.alone = false;
        assert_eq!(server.handle(&again(9, ip(103)), NOW), []);
    }

    #[test]
    fn a_lease_of_the_server_before() {
        let mut server = server();
        let address = lease(&mut server, 1, NOW);
        let again = |device, address| message(Kind::Request, device, &[(option::REQUESTED, address)]);
        // Asked first, and only once. Then the device keeps its address.
        assert_eq!(server.handle(&again(9, ip(103)), NOW), [Action::Probe(ip(103))]);
        assert_eq!(server.handle(&again(9, ip(103)), NOW), []);
        let actions = server.probed(ip(103), None, NOW);
        assert!(matches!(&actions[..], [Action::Store(lease), Action::Send(..)] if lease.address == ip(103)));
        assert_eq!(answer(&actions), Some((Kind::Ack, ip(103))));
        // It may answer the question itself.
        assert_eq!(server.handle(&again(8, ip(102)), NOW), [Action::Probe(ip(102))]);
        assert_eq!(answer(&server.probed(ip(102), Some(mac(8)), NOW)), Some((Kind::Ack, ip(102))));
        // Taken, not for devices, or unknown to a server with a list of devices.
        for taken in [address, ip(50), ROUTER, SERVER] {
            assert_eq!(server.handle(&again(7, taken), NOW), [], "{taken}");
        }
        // Somebody else has it.
        assert_eq!(server.handle(&again(7, ip(100)), NOW + 2 * DAY), [Action::Probe(ip(100))]);
        let actions = server.probed(ip(100), Some(mac(66)), NOW + 2 * DAY);
        assert_eq!(actions[0], Action::Conflict(ip(100), mac(66)));
        assert_eq!(answer(&actions), Some((Kind::Nak, [0; 4].into())));
        let mut server = Server::new(Settings { known_only: true, ..settings() }, []).expect("right settings");
        assert_eq!(server.handle(&again(9, ip(103)), NOW), []);
    }

    #[test]
    fn renewing_a_lease() {
        let mut server = server();
        let address = lease(&mut server, 1, NOW);
        let actions = server.handle(&uses(Kind::Request, 1, address), NOW + DAY / 2);
        assert!(matches!(&actions[..], [Action::Store(lease), Action::Send(..)] if lease.until == NOW + DAY + DAY / 2));
        // After a loss of all leases, whoever uses a free address keeps it.
        assert_eq!(answer(&server.handle(&uses(Kind::Request, 2, ip(103)), NOW)), Some((Kind::Ack, ip(103))));
        // But not the address of somebody else, of the router or of this server.
        for taken in [address, ROUTER, SERVER, ip(255), ip(0), ip(50)] {
            let refused = answer(&server.handle(&uses(Kind::Request, 3, taken), NOW));
            assert_eq!(refused, Some((Kind::Nak, [0; 4].into())), "{taken}");
        }
        assert_eq!(server.handle(&uses(Kind::Request, 3, [10, 0, 0, 5].into()), NOW), []);
    }

    #[test]
    fn a_device_keeps_its_address_until_somebody_needs_it() {
        let mut server = server();
        // The router has one of the four.
        let all: Vec<Ipv4Addr> = (1..=3).map(|device| lease(&mut server, device, NOW + i64::from(device))).collect();
        assert_eq!(all, [ip(100), ip(102), ip(103)]);
        assert_eq!(discover(&mut server, 4, NOW), None, "the range is full");
        let later = NOW + 2 * DAY;
        assert_eq!(discover(&mut server, 2, later), Some(ip(102)), "the same one as before");
        assert_eq!(lease(&mut server, 4, later), ip(100), "the one that nobody has used for the longest time");
        assert_eq!(lease(&mut server, 1, later), ip(103));
        assert_eq!(server.leases(later).count(), 2);
    }

    #[test]
    fn an_offer_is_kept_for_a_minute() {
        let mut server = server();
        for device in 1..=3 {
            discover(&mut server, device, NOW).expect("an offer");
        }
        assert_eq!(discover(&mut server, 4, NOW + OFFER - 1), None);
        assert_eq!(discover(&mut server, 4, NOW + OFFER), Some(ip(100)));
        // A lease does not become shorter because its device asks again.
        let address = lease(&mut server, 4, NOW + OFFER);
        discover(&mut server, 4, NOW + OFFER);
        assert!(server.leases(NOW + DAY).any(|lease| lease.address == address));
    }

    #[test]
    fn declined_and_released_addresses() {
        let mut server = server();
        let address = lease(&mut server, 1, NOW);
        let options = [(option::SERVER, SERVER), (option::REQUESTED, address)];
        // Only its own device can say so.
        assert_eq!(server.handle(&message(Kind::Decline, 2, &options), NOW), []);
        assert_eq!(server.handle(&uses(Kind::Release, 2, address), NOW), []);
        assert_eq!(server.leases(NOW).count(), 1);
        let actions = server.handle(&message(Kind::Decline, 1, &options), NOW);
        assert!(matches!(&actions[..], [Action::Store(lease)] if lease.until == NOW), "{actions:?}");
        assert_eq!(server.leases(NOW).count(), 0);
        let other = lease(&mut server, 1, NOW);
        assert_ne!(other, address);

        let actions = server.handle(&uses(Kind::Release, 1, other), NOW);
        assert!(matches!(&actions[..], [Action::Store(lease)] if lease.until == NOW), "{actions:?}");
        assert_eq!(server.handle(&uses(Kind::Release, 1, other), NOW), [], "once is enough");
        // The declined one is out of use for a while.
        assert_eq!(lease(&mut server, 2, NOW), ip(103));
        assert_eq!(lease(&mut server, 3, NOW), other);
        assert_eq!(discover(&mut server, 4, NOW), None);
        assert_eq!(discover(&mut server, 4, NOW + DECLINED), Some(address));
    }

    #[test]
    fn a_device_with_its_own_address_gets_only_settings() {
        let mut server = server();
        let actions = server.handle(&uses(Kind::Inform, 1, ip(7)), NOW);
        let [Action::Send(Target::Address(to), ack)] = &actions[..] else { panic!("{actions:?}") };
        assert_eq!((*to, ack.kind, ack.yours), (ip(7), Kind::Ack, [0; 4].into()));
        assert!(!ack.options.iter().any(|(number, _)| *number == option::LEASE));
        assert_eq!(server.handle(&uses(Kind::Inform, 1, [10, 0, 0, 5].into()), NOW), []);
    }

    #[test]
    fn leases_from_before_count() {
        let mut first = server();
        let address = lease(&mut first, 1, NOW);
        let mut leases: Vec<Lease> = first.leases(NOW).collect();
        // Outside of the range that counts now.
        leases.push(Lease { address: ip(50), client: Client::Mac(mac(7)), mac: mac(7), until: NOW + DAY, name: None });
        let mut second = Server::new(settings(), leases).expect("right settings");
        assert_eq!((second.leases(NOW).count(), second.used(NOW)), (2, 1), "it still uses the address");
        assert_eq!(answer(&second.handle(&uses(Kind::Request, 7, ip(50)), NOW)), Some((Kind::Nak, [0; 4].into())));
        assert_ne!(lease(&mut second, 2, NOW), address);
        assert_eq!(answer(&second.handle(&uses(Kind::Request, 1, address), NOW)), Some((Kind::Ack, address)));
    }

    #[test]
    fn wrong_settings_are_refused() {
        let good = settings();
        for wrong in [
            Settings { prefix: 31, ..good.clone() },
            Settings { prefix: 0, ..good.clone() },
            Settings { first: ip(104), ..good.clone() },
            Settings { last: [192, 0, 3, 1].into(), ..good.clone() },
            Settings { router: Some([10, 0, 0, 1].into()), ..good.clone() },
            Settings { lease: 60, ..good.clone() },
            Settings { fixed: vec![fixed(1, [10, 0, 0, 1].into())], ..good.clone() },
            Settings { fixed: vec![fixed(1, SERVER)], ..good.clone() },
            Settings { fixed: vec![fixed(1, ip(255))], ..good.clone() },
            Settings { options: vec![(43, vec![0; 256])], ..good.clone() },
            Settings { prefix: 8, first: [192, 0, 0, 1].into(), last: [192, 9, 0, 1].into(), ..good },
        ] {
            assert!(wrong.check().is_err(), "{wrong:?}");
        }
        assert_eq!(settings().check(), Ok(()));
        for twice in [[fixed(1, ip(9)), fixed(1, ip(8))], [fixed(1, ip(9)), fixed(2, ip(9))]] {
            assert!(Server::new(Settings { fixed: twice.into(), ..settings() }, []).is_err());
        }
    }

    #[test]
    fn an_address_in_use_is_not_offered() {
        let mut server = server();
        let first = message(Kind::Discover, 1, &[]);
        assert_eq!(server.handle(&first, NOW), [Action::Probe(ip(100))]);
        // It asks again while nobody knows yet: only the last question gets the answer.
        let again = Message { transaction: 7, ..first.clone() };
        assert_eq!(server.handle(&again, NOW + 1), []);
        // Nobody can choose the address yet, and another device gets another one.
        assert_eq!(answer(&choose(&mut server, 1, ip(100), NOW + 1)), Some((Kind::Nak, [0; 4].into())));
        assert_eq!(server.handle(&message(Kind::Discover, 2, &[]), NOW + 1), [Action::Probe(ip(102))]);
        // A printer that nobody told this server about.
        let actions = server.probed(ip(100), Some(mac(99)), NOW + 1);
        assert_eq!(actions, [Action::Conflict(ip(100), mac(99)), Action::Probe(ip(103))]);
        let actions = server.probed(ip(103), None, NOW + 1);
        assert!(matches!(&actions[..], [Action::Send(_, offer)] if offer.transaction == 7 && offer.yours == ip(103)));
        // The device itself still uses its address from before.
        assert_eq!(answer(&server.probed(ip(102), Some(mac(2)), NOW + 1)), Some((Kind::Offer, ip(102))));
        // Nobody waits for these.
        assert_eq!(server.probed(ip(102), None, NOW + 1), []);
        assert_eq!(server.probed(ip(9), None, NOW + 1), []);
        assert_eq!(server.used(NOW + 1), 1, "offers do not count, the address of the printer does");
        assert_eq!(discover(&mut server, 3, NOW + 1), None);
        let later = [3, 4, 5].map(|device| discover(&mut server, device, NOW + 1 + DECLINED));
        assert_eq!(later, [Some(ip(102)), Some(ip(103)), Some(ip(100))]);
    }

    #[test]
    fn a_device_with_a_valid_lease_does_not_wait() {
        let mut server = server();
        let address = lease(&mut server, 1, NOW);
        let ask = message(Kind::Discover, 1, &[]);
        assert_eq!(answer(&server.handle(&ask, NOW + DAY - 1)), Some((Kind::Offer, address)));
        assert_eq!(server.handle(&ask, NOW + DAY), [Action::Probe(address)], "others could have taken it");
    }

    #[test]
    fn fixed_addresses() {
        // One outside of the range and one in it.
        let settings = Settings { fixed: vec![fixed(1, ip(20)), fixed(2, ip(100))], ..settings() };
        let mut server = Server::new(settings, []).expect("right settings");
        assert_eq!(server.size(), 2);
        assert_eq!(lease(&mut server, 1, NOW), ip(20));
        assert_eq!((server.used(NOW), server.leases(NOW).count()), (0, 1));
        assert_eq!(lease(&mut server, 3, NOW), ip(102), "the first one belongs to somebody");
        let wanted = message(Kind::Discover, 4, &[(option::REQUESTED, ip(100))]);
        assert_eq!(answer(&handle(&mut server, &wanted, NOW)), Some((Kind::Offer, ip(103))));
        assert_eq!(discover(&mut server, 5, NOW), None, "the range is full");
        // The MAC address counts, whatever identifier an operating system sends.
        for id in [b"one", b"two"] {
            let device = Message { client: Client::Id(id.into()), ..message(Kind::Discover, 2, &[]) };
            assert_eq!(answer(&handle(&mut server, &device, NOW)), Some((Kind::Offer, ip(100))));
        }
        // An identifier as the key.
        let by_id = Fixed { client: Client::Id(b"abc".into()), address: ip(30), name: None };
        let mut server = Server::new(Settings { fixed: vec![by_id], ..super::tests::settings() }, []).expect("right");
        let device = Message { client: Client::Id(b"abc".into()), ..message(Kind::Discover, 9, &[]) };
        assert_eq!(answer(&handle(&mut server, &device, NOW)), Some((Kind::Offer, ip(30))));
    }

    #[test]
    fn a_new_fixed_address_waits_until_it_is_free() {
        let mut before = server();
        // Known by an identifier, as most devices are.
        let device = |kind, number: u8, current| {
            let client = Client::Id(vec![0, number]);
            Message { client, current, ..message(kind, number, &[]) }
        };
        for number in [1, 2] {
            handle(&mut before, &device(Kind::Discover, number, [0; 4].into()), NOW);
            let options = [(option::SERVER, SERVER), (option::REQUESTED, ip([100, 102][usize::from(number) - 1]))];
            let choice = Message { client: Client::Id(vec![0, number]), ..message(Kind::Request, number, &options) };
            assert!(matches!(before.handle(&choice, NOW)[..], [Action::Store(_), _]));
        }
        // Device 1 keeps what it has. Device 3 gets what device 2 still has.
        let next = Settings { fixed: vec![fixed(1, ip(100)), fixed(3, ip(102))], ..settings() };
        let mut server = Server::new(next, before.leases(NOW)).expect("right settings");
        let later = NOW + DAY / 2;
        let renewal = server.handle(&device(Kind::Request, 1, ip(100)), later);
        assert_eq!(answer(&renewal), Some((Kind::Ack, ip(100))));
        assert_eq!(lease(&mut server, 3, later), ip(103), "for now");
        let nak = Some((Kind::Nak, [0; 4].into()));
        assert_eq!(answer(&server.handle(&device(Kind::Request, 2, ip(102)), later)), nak);
        assert_eq!(discover(&mut server, 9, later), None);
        // The old address of device 2 is still not free: nobody knows whether it has heard this.
        assert_eq!(answer(&server.handle(&uses(Kind::Request, 3, ip(103)), later + 100)), Some((Kind::Ack, ip(103))));
        let free = NOW + DAY;
        assert_eq!(answer(&server.handle(&uses(Kind::Request, 3, ip(103)), free)), nak);
        assert_eq!(lease(&mut server, 3, free), ip(102));
        // Without the entry again, the devices keep their addresses.
        let mut last = Server::new(super::tests::settings(), server.leases(free)).expect("right settings");
        assert_eq!(answer(&last.handle(&device(Kind::Request, 1, ip(100)), free)), Some((Kind::Ack, ip(100))));
    }

    #[test]
    fn a_device_that_does_not_accept_keeps_what_it_has() {
        let mut before = server();
        assert_eq!(lease(&mut before, 1, NOW), ip(100));
        let next = Settings { fixed: vec![fixed(1, ip(20))], ..settings() };
        let start = || Server::new(next.clone(), before.leases(NOW)).expect("right settings");
        let has_old = |server: &Server| server.leases(NOW).map(|lease| lease.address).eq([ip(100)]);

        let mut server = start();
        assert_eq!(discover(&mut server, 1, NOW), Some(ip(20)));
        assert!(has_old(&server), "the offer alone changes nothing");
        assert_eq!(discover(&mut server, 2, NOW), Some(ip(102)));
        // It has chosen another server.
        let options = [(option::SERVER, ip(2)), (option::REQUESTED, ip(50))];
        assert_eq!(server.handle(&message(Kind::Request, 1, &options), NOW), []);
        assert!(has_old(&server));
        // With the answer, it gives up the old one.
        assert_eq!(lease(&mut server, 1, NOW), ip(20));
        assert!(server.leases(NOW).map(|lease| lease.address).eq([ip(20)]));

        // Somebody else has the fixed address: then the old one is good enough, without another question.
        let mut server = start();
        assert_eq!(server.handle(&message(Kind::Discover, 1, &[]), NOW), [Action::Probe(ip(20))]);
        let actions = server.probed(ip(20), Some(mac(9)), NOW);
        assert_eq!(answer(&actions), Some((Kind::Offer, ip(100))));
        assert_eq!(answer(&choose(&mut server, 1, ip(100), NOW + 1)), Some((Kind::Ack, ip(100))));
        assert_eq!(answer(&server.handle(&uses(Kind::Request, 1, ip(100)), NOW + 99)), Some((Kind::Ack, ip(100))));
    }

    #[test]
    fn only_known_devices() {
        let settings = Settings { known_only: true, fixed: vec![fixed(1, ip(20))], ..settings() };
        let mut server = Server::new(settings, []).expect("right settings");
        assert_eq!(server.handle(&message(Kind::Discover, 2, &[]), NOW), []);
        let nak = Some((Kind::Nak, [0; 4].into()));
        assert_eq!(answer(&server.handle(&uses(Kind::Request, 2, ip(103)), NOW)), nak);
        assert_eq!(server.handle(&message(Kind::Discover, 1, &[]), NOW), [Action::Probe(ip(20))]);
        // Its own address is taken: one from the range is better than none.
        let actions = server.probed(ip(20), Some(mac(9)), NOW);
        assert_eq!(actions, [Action::Conflict(ip(20), mac(9)), Action::Probe(ip(100))]);
    }

    #[test]
    fn too_many_new_devices() {
        let last = [192, 0, 3, 254].into();
        let settings = Settings { server: SERVER, prefix: 22, first: [192, 0, 0, 2].into(), last, ..settings() };
        let mut server = Server::new(settings, []).expect("right settings");
        let known = lease(&mut server, 1, NOW);
        let stranger = |number: usize| {
            let mac = [2, 1, 0, 0, (number >> 8) as u8, number as u8];
            Message { mac, client: Client::Mac(mac), ..message(Kind::Discover, 1, &[]) }
        };
        let come = |server: &mut Server, numbers: std::ops::Range<usize>, now| {
            numbers.filter(|number| !server.handle(&stranger(*number), now).is_empty()).count() as i64
        };
        assert_eq!(come(&mut server, 0..600, NOW), BURST - 1);
        assert!(server.is_limited(NOW) && !server.is_limited(NOW + 60));
        assert_eq!(come(&mut server, 1000..1100, NOW + 10), 10);
        // Known ones do not notice.
        assert_eq!(answer(&server.handle(&uses(Kind::Request, 1, known), NOW + 100)), Some((Kind::Ack, known)));
        // A clock that jumps gives nobody more, and does not stop it for good.
        assert_eq!(come(&mut server, 2000..2100, NOW - 1000 * DAY), 0);
        assert_eq!(come(&mut server, 2000..2100, NOW - 1000 * DAY + 5), 5);
    }

    #[test]
    fn a_device_that_asks_all_the_time_does_not_fill_the_disk() {
        let mut server = server();
        let address = lease(&mut server, 1, NOW);
        let renew = uses(Kind::Request, 1, address);
        let actions = server.handle(&renew, NOW + 59);
        let [Action::Send(_, ack)] = &actions[..] else { panic!("{actions:?}") };
        let left = (DAY as u32 - 59).to_be_bytes().to_vec();
        assert!(ack.options.contains(&(option::LEASE, left)), "the time that is really left");
        assert_eq!(server.handle(&renew, NOW + 60).len(), 2);
        // What is not in the file does not count.
        server.not_stored(address);
        assert!(matches!(server.handle(&renew, NOW + 61)[..], [Action::Store(_), _]));
        assert!(matches!(server.handle(&renew, NOW + 62)[..], [Action::Send(..)]));
        // With another clock, there is as much time left as before.
        server.shift(5 * DAY);
        assert!(server.leases(NOW).eq([server.leases(NOW + 6 * DAY + 60).next().expect("still valid")]));
        assert_eq!(server.leases(NOW + 6 * DAY + 61).count(), 0);
        server.shift(-5 * DAY);
        // The clock was years ahead: the lease must not last that long.
        let actions = server.handle(&renew, NOW - 1000 * DAY);
        assert!(matches!(&actions[..], [Action::Store(lease), _] if lease.until == NOW - 999 * DAY), "{actions:?}");
    }

    #[test]
    fn further_options_and_short_answers() {
        let options = vec![(42, vec![192, 0, 2, 7]), (66, b"boot".to_vec()), (43, vec![0; 250]), (67, b"x".into())];
        let settings = Settings { options, ..settings() };
        let mut server = Server::new(settings, []).expect("right settings");
        let mut numbers = |more: Message| {
            let actions = handle(&mut server, &more, NOW);
            let [Action::Send(_, reply)] = &actions[..] else { panic!("{actions:?}") };
            assert!(reply.write().len() <= more.room.max(300));
            reply
                .options
                .iter()
                .map(|(number, _)| *number)
                .filter(|number| *number >= 40 && *number < 50 || *number > 60)
                .collect::<Vec<u8>>()
        };
        let ask = message(Kind::Discover, 1, &[]);
        assert_eq!(numbers(Message { room: 1000, ..ask.clone() }), [42, 66, 43, 67]);
        assert_eq!(numbers(Message { room: 548, ..ask.clone() }), [42, 66, 67], "only what fits");
        assert_eq!(numbers(Message { wanted: Some(vec![1, 66]), ..ask }), [66]);
    }

    #[test]
    fn an_address_at_once() {
        let mut server = Server::new(Settings { rapid_commit: true, ..settings() }, []).expect("right settings");
        let ask = Message { rapid_commit: true, ..message(Kind::Discover, 1, &[]) };
        let actions = handle(&mut server, &ask, NOW);
        let [Action::Store(_), Action::Send(_, ack)] = &actions[..] else { panic!("{actions:?}") };
        assert!(ack.kind == Kind::Ack && ack.options.contains(&(option::RAPID_COMMIT, Vec::new())));
        // Both sides have to want it.
        assert_eq!(discover(&mut server, 2, NOW), Some(ip(102)));
        let mut usual = super::tests::server();
        assert_eq!(answer(&handle(&mut usual, &ask, NOW)), Some((Kind::Offer, ip(100))));
    }
}
