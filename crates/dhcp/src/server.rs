//! Who gets which address. Knows no sockets, files or clocks: it gets messages and the time, and says what
//! is to be done.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::message::{Client, Kind, Mac, Message, Reply, option};

/// Seconds for which an offered address is kept for the device.
const OFFER: i64 = 60;
/// Seconds for which an address is not used after a device has found that somebody else has it.
const DECLINED: i64 = 600;
/// Most addresses in a range.
pub const MAX_RANGE: u32 = 65_536;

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

    /// Whether a device may get this address.
    fn is_usable(&self, address: Ipv4Addr) -> bool {
        (self.first..=self.last).contains(&address)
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
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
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
    state: State,
}

/// The addresses of one network. An entry stays after its time, so that a device that comes back gets the
/// same address; it goes when another device needs the address. So there are never more entries than
/// addresses in the range.
#[derive(Debug)]
pub struct Server {
    settings: Settings,
    entries: HashMap<Ipv4Addr, Entry>,
    clients: HashMap<Client, Ipv4Addr>,
}

impl Server {
    /// Starts with the leases from before.
    pub fn new(settings: Settings, leases: impl IntoIterator<Item = Lease>) -> Result<Server, &'static str> {
        settings.check()?;
        let mut server = Server { settings, entries: HashMap::new(), clients: HashMap::new() };
        for lease in leases {
            // The range can be another one by now.
            if server.settings.is_usable(lease.address) {
                server.set(lease.address, &lease.client, lease.mac, lease.until, State::Leased);
            }
        }
        Ok(server)
    }

    /// How many addresses devices can have.
    pub fn size(&self) -> u32 {
        let all = u32::from(self.settings.first)..=u32::from(self.settings.last);
        all.filter(|number| self.settings.is_usable(Ipv4Addr::from(*number))).count() as u32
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

    fn discover(&mut self, message: &Message, now: i64) -> Vec<Action> {
        let Some(address) = self.choose(message, now) else { return Vec::new() };
        // An offer never shortens a lease that the device still has.
        let has_lease = |entry: &Entry| entry.state == State::Leased && entry.until > now;
        if !self.entries.get(&address).is_some_and(has_lease) {
            self.set(address, &message.client, message.mac, now + OFFER, State::Offered);
        }
        vec![self.answer(message, Kind::Offer, address)]
    }

    /// The four forms of RFC 2131, section 4.3.2.
    fn request(&mut self, message: &Message, now: i64) -> Vec<Action> {
        let own = self.clients.get(&message.client).copied();
        match (message.server, message.requested, message.current) {
            // The device has chosen a server.
            (Some(server), _, _) if server != self.settings.server => {
                self.forget_offer(message);
                Vec::new()
            }
            (Some(_), Some(wanted), Ipv4Addr::UNSPECIFIED) => {
                if own == Some(wanted) {
                    self.lease(message, wanted, now)
                } else {
                    self.refuse(message)
                }
            }
            // It has started again and still knows its address.
            (None, Some(wanted), Ipv4Addr::UNSPECIFIED) => match own {
                _ if !self.settings.is_local(wanted) => self.refuse(message),
                Some(own) if own == wanted => self.lease(message, wanted, now),
                Some(_) => self.refuse(message),
                // Another server may know it. If not, the device soon begins from the start.
                None => Vec::new(),
            },
            // It uses the address and wants to keep it.
            (None, None, current) if !current.is_unspecified() => match own {
                Some(own) if own == current => self.lease(message, current, now),
                _ if !self.settings.is_local(current) => Vec::new(),
                _ if self.is_free(current, now) => self.lease(message, current, now),
                _ => self.refuse(message),
            },
            _ => Vec::new(),
        }
    }

    fn lease(&mut self, message: &Message, address: Ipv4Addr, now: i64) -> Vec<Action> {
        let until = now + i64::from(self.settings.lease);
        self.set(address, &message.client, message.mac, until, State::Leased);
        let lease = Lease { address, client: message.client.clone(), mac: message.mac, until };
        vec![Action::Store(lease), self.answer(message, Kind::Ack, address)]
    }

    fn decline(&mut self, message: &Message, now: i64) -> Vec<Action> {
        let own = self.clients.get(&message.client).copied();
        let is_own = own.is_some() && own == message.requested && message.server == Some(self.settings.server);
        let Some(address) = own.filter(|_| is_own) else { return Vec::new() };
        self.set(address, &message.client, message.mac, now + DECLINED, State::Declined);
        // The device must get another one.
        self.clients.remove(&message.client);
        vec![Action::Store(Lease { address, client: message.client.clone(), mac: message.mac, until: now })]
    }

    fn release(&mut self, message: &Message, now: i64) -> Vec<Action> {
        let own = self.clients.get(&message.client).copied().filter(|own| *own == message.current);
        let Some(entry) = own.and_then(|own| self.entries.get_mut(&own)) else { return Vec::new() };
        if entry.state != State::Leased || entry.until <= now {
            return Vec::new();
        }
        entry.until = now;
        let address = message.current;
        vec![Action::Store(Lease { address, client: message.client.clone(), mac: message.mac, until: now })]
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

    /// The address for a device: its own one, the one that it wants, or the one that nobody has used for
    /// the longest time.
    fn choose(&self, message: &Message, now: i64) -> Option<Ipv4Addr> {
        if let Some(own) = self.clients.get(&message.client) {
            return Some(*own);
        }
        if let Some(wanted) = message.requested.filter(|wanted| self.is_free(*wanted, now)) {
            return Some(wanted);
        }
        let mut oldest: Option<(i64, Ipv4Addr)> = None;
        for number in u32::from(self.settings.first)..=u32::from(self.settings.last) {
            let address = Ipv4Addr::from(number);
            if !self.settings.is_usable(address) {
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

    fn is_free(&self, address: Ipv4Addr, now: i64) -> bool {
        self.settings.is_usable(address) && self.entries.get(&address).is_none_or(|entry| entry.until <= now)
    }

    /// Gives an address to a device, and takes both from whom they were connected with before.
    fn set(&mut self, address: Ipv4Addr, client: &Client, mac: Mac, until: i64, state: State) {
        if let Some(old) = self.clients.insert(client.clone(), address)
            && old != address
        {
            self.entries.remove(&old);
        }
        let entry = Entry { client: client.clone(), mac, until, state };
        if let Some(old) = self.entries.insert(address, entry)
            && old.client != *client
            && self.clients.get(&old.client) == Some(&address)
        {
            self.clients.remove(&old.client);
        }
    }

    fn forget_offer(&mut self, message: &Message) {
        if let Some(address) = self.clients.get(&message.client).copied()
            && self.entries.get(&address).is_some_and(|entry| entry.state == State::Offered)
        {
            self.entries.remove(&address);
            self.clients.remove(&message.client);
        }
    }

    fn answer(&self, message: &Message, kind: Kind, address: Ipv4Addr) -> Action {
        let lease = self.settings.lease;
        let mut options = self.identity(message);
        // 7/8 without the danger of an overflow.
        for (number, seconds) in
            [(option::LEASE, lease), (option::RENEW, lease / 2), (option::REBIND, lease - lease / 8)]
        {
            options.push((number, seconds.to_be_bytes().into()));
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
        if let Some(domain) = &settings.domain {
            options.push((option::DOMAIN, domain.clone().into()));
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
        Action::Send(target, Reply { kind, transaction, broadcast, current, yours, mac, options })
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
        }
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
            Action::Store(_) => None,
        });
        let first = answers.next();
        assert_eq!(answers.next(), None);
        first
    }

    fn discover(server: &mut Server, device: u8, now: i64) -> Option<Ipv4Addr> {
        let (kind, address) = answer(&server.handle(&message(Kind::Discover, device, &[]), now))?;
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
        let actions = server.handle(&message(Kind::Discover, 1, &[]), NOW);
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
        assert_eq!(target(server.handle(&loud, NOW)), Target::Broadcast);
        let address = lease(&mut server, 1, NOW);
        assert_eq!(target(server.handle(&uses(Kind::Request, 1, address), NOW)), Target::Address(address));
        assert_eq!(target(choose(&mut server, 1, ip(102), NOW)), Target::Broadcast, "a refusal");
        // RFC 6842.
        let id = Message { client: Client::Id(b"abc".into()), ..message(Kind::Discover, 1, &[]) };
        let actions = server.handle(&id, NOW);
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
        leases.push(Lease { address: ip(50), client: Client::Mac(mac(7)), mac: mac(7), until: NOW + DAY });
        let mut second = Server::new(settings(), leases).expect("right settings");
        assert_eq!(second.leases(NOW).count(), 1);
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
            Settings { prefix: 8, first: [192, 0, 0, 1].into(), last: [192, 9, 0, 1].into(), ..good },
        ] {
            assert!(wrong.check().is_err(), "{wrong:?}");
        }
        assert_eq!(settings().check(), Ok(()));
    }
}
