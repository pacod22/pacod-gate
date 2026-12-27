//! Whole conversations of up to eight devices with the DHCP server: no address belongs to two devices.
#![no_main]

use std::collections::{HashMap, VecDeque};

use libfuzzer_sys::fuzz_target;
use pacod_gate_dhcp::{
    Action, Book, Client, Fixed, Kind, Lease, Message, Server, Settings, Target, dnsmasq, frame, label, option, search,
};

fuzz_target!(|bytes: &[u8]| {
    // The whole input as one message.
    if let Some(name) = Message::parse(bytes).and_then(|message| label(&message.name?)) {
        assert!((1..=63).contains(&name.len()) && !name.starts_with('-') && !name.ends_with('-'));
    }
    let _ = frame::holder(bytes);
    if let Some(server) = search::server(bytes) {
        assert!(!server.is_unspecified() && !server.is_multicast() && !server.is_broadcast());
    }
    // The leases of Pi-hole: what is taken over can be written and is read again.
    if let Ok(taken) = str::from_utf8(bytes).map_err(|_| "").and_then(|text| dnsmasq::read(text, 1_800_000_000)) {
        let (mut book, count) = (taken.book, taken.current);
        let (again, damaged) = Book::read(book.write(1_800_000_000).as_bytes());
        assert_eq!(damaged, 0);
        assert!(again.leases().iter().filter(|lease| lease.until > 1_800_000_000).count() <= count);
    }
    // The file with leases: what is read can be written, and is read again.
    let (mut book, _) = Book::read(bytes);
    let short = book.write(0);
    assert_eq!(Book::read(short.as_bytes()).1, 0);
    // Four devices want two names. Nobody loses one to another device, also not when the file is read again.
    let mut book = Book::default();
    let (mut file, mut time) = (String::new(), 1_800_000_000);
    let mut owners: HashMap<String, (Client, i64)> = HashMap::new();
    // The file is read again and again, so not too many.
    for step in bytes.chunks_exact(3).take(64) {
        time += i64::from(step[0]);
        let mac = [2, 0, 0, 0, 0, step[1] % 4];
        let name = [None, Some("tv"), Some("radio")][usize::from(step[1] >> 2) % 3].map(String::from);
        let until = time + i64::from(step[2]) * 4;
        // No two devices have an address at the same time, as the server guarantees.
        let address = [192, 0, 2, mac[5] * 2 + step[1] % 2].into();
        file += &book.add(Lease { address, client: Client::Mac(mac), mac, until, name }, time);
        for book in [&book, &Book::read(file.as_bytes()).0].into_iter().take(1 + usize::from(step[0] % 32 == 0)) {
            let mut names = HashMap::new();
            for lease in book.named(time) {
                let name = lease.name.clone().expect("a name");
                let owner = owners.get(&name);
                assert!(owner.is_none_or(|(client, until)| *client == lease.client || *until <= time));
                assert!(names.insert(name, (lease.client.clone(), lease.until)).is_none());
            }
            owners = names;
        }
    }
    // Devices 0 and 1 have a fixed address, one of them in the range.
    let fixed = |device: u8, last: u8| {
        let client = Client::Mac([2, 0, 0, 0, 0, device]);
        Fixed { client, address: [192, 0, 2, last].into(), name: None }
    };
    let kind = bytes.first().copied().unwrap_or(0);
    let settings = Settings {
        server: [192, 0, 2, 1].into(),
        prefix: 24,
        first: [192, 0, 2, 100].into(),
        last: [192, 0, 2, 105].into(),
        router: Some([192, 0, 2, 101].into()),
        dns: vec![[192, 0, 2, 1].into()],
        domain: None,
        lease: 600,
        known_only: kind & 1 != 0,
        rapid_commit: kind & 2 != 0,
        alone: kind & 8 != 0,
        options: vec![(43, vec![0; 250]), (66, b"boot".to_vec())],
        fixed: if kind & 4 != 0 { vec![fixed(0, 20), fixed(1, 100)] } else { Vec::new() },
    };
    let mut server = Server::new(settings, []).expect("right settings");
    let mut now = 1_800_000_000;
    // What the devices know: who has an address, and until when.
    let mut known: HashMap<std::net::Ipv4Addr, (Client, i64)> = HashMap::new();
    for step in bytes.chunks_exact(8) {
        now += i64::from(step[0]) * 4;
        let mut message = [0; 240 + 16];
        message[..3].copy_from_slice(&[1, 1, 6]);
        message[10] = step[1] & 0x80;
        // The field with the current address, and two options, each used or replaced by padding.
        if step[1] & 1 != 0 {
            message[12..16].copy_from_slice(&[192, 0, 2, step[2]]);
        }
        message[28..34].copy_from_slice(&[2, 0, 0, 0, 0, step[3] % 8]);
        message[236..243].copy_from_slice(&[99, 130, 83, 99, 53, 1, step[4] % 9]);
        if step[1] & 2 != 0 {
            message[243..249].copy_from_slice(&[50, 4, 192, 0, 2, step[5]]);
        }
        if step[1] & 4 != 0 {
            message[249..255].copy_from_slice(&[54, 4, 192, 0, 2, step[6] % 3]);
        }
        message[255] = 255;
        let Some(mut message) = Message::parse(&message) else { continue };
        message.rapid_commit = step[7] & 0x80 != 0;
        let mut stored = None;
        let mut actions = VecDeque::from(server.handle(&message, now));
        while let Some(action) = actions.pop_front() {
            match action {
                Action::Probe(address) => {
                    // The answer comes later, or never, for one of eight addresses each.
                    if step[7] & 7 != address.octets()[3] & 7 {
                        // Some addresses belong to a stranger.
                        let is_taken = step[7] >> 3 & 7 == address.octets()[3] & 7;
                        actions.extend(server.probed(address, is_taken.then_some([2, 9, 9, 9, 9, 9]), now));
                    }
                }
                Action::Conflict(address, mac) => {
                    assert_eq!(mac, [2, 9, 9, 9, 9, 9]);
                    assert!(server.leases(now).all(|lease| lease.address != address));
                }
                Action::Store(lease) => {
                    assert_eq!(lease.client, message.client);
                    if lease.until <= now {
                        known.remove(&lease.address);
                    }
                    stored = Some(lease);
                }
                Action::Send(target, reply) => {
                    assert!((300..=576).contains(&reply.write().len()));
                    assert!(frame::packet([192, 0, 2, 1].into(), reply.yours, &reply.write()).is_some());
                    assert_eq!((reply.mac, reply.transaction), (message.mac, message.transaction));
                    assert!(target != Target::Address([0; 4].into()));
                    if !reply.yours.is_unspecified() {
                        let last = reply.yours.octets()[3];
                        let device = message.mac[5];
                        let is_fixed = kind & 4 != 0 && (last == 20 && device == 0 || last == 100 && device == 1);
                        let is_reserved = kind & 4 != 0 && last == 100;
                        let may = kind & 1 == 0 || kind & 4 != 0 && device < 2;
                        assert!(is_fixed || may && !is_reserved && (100..=105).contains(&last) && last != 101);
                        let holder = known.get(&reply.yours);
                        assert!(holder.is_none_or(|(client, until)| *client == message.client || *until <= now));
                    }
                    if reply.kind == Kind::Ack && !reply.yours.is_unspecified() {
                        match stored.take() {
                            Some(lease) => {
                                assert_eq!(lease.address, reply.yours);
                                // Whoever gets a new address gives up the old one.
                                known.retain(|_, (client, _)| *client != message.client);
                                known.insert(lease.address, (lease.client, lease.until));
                            }
                            // Renewed a moment ago: what is stored still counts for as long as the device thinks.
                            None => {
                                let (client, until) = known.get(&reply.yours).expect("stored before");
                                let time = reply.options.iter().find(|(number, _)| *number == option::LEASE);
                                let time = time.expect("a lease time").1[..].try_into().expect("4 bytes");
                                assert_eq!(
                                    (client, *until),
                                    (&message.client, now + i64::from(u32::from_be_bytes(time)))
                                );
                            }
                        }
                    }
                }
            }
        }
        for (address, (client, until)) in &known {
            if *until > now {
                assert!(server.leases(now).any(|lease| lease.address == *address && lease.client == *client));
            }
        }
    }
});
