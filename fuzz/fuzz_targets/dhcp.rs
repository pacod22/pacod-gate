//! Whole conversations of up to eight devices with the DHCP server: no address belongs to two devices.
#![no_main]

use std::collections::HashMap;

use libfuzzer_sys::fuzz_target;
use pacod_gate_dhcp::{Action, Client, Kind, Message, Server, Settings, Target, frame};

fuzz_target!(|bytes: &[u8]| {
    // The whole input as one message.
    let _ = Message::parse(bytes);
    let settings = Settings {
        server: [192, 0, 2, 1].into(),
        prefix: 24,
        first: [192, 0, 2, 100].into(),
        last: [192, 0, 2, 105].into(),
        router: Some([192, 0, 2, 101].into()),
        dns: vec![[192, 0, 2, 1].into()],
        domain: None,
        lease: 600,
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
        let Some(message) = Message::parse(&message) else { continue };
        let mut stored = None;
        for action in server.handle(&message, now) {
            match action {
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
                        assert!((100..=105).contains(&last) && last != 101, "{}", reply.yours);
                        let holder = known.get(&reply.yours);
                        assert!(holder.is_none_or(|(client, until)| *client == message.client || *until <= now));
                    }
                    if reply.kind == Kind::Ack && !reply.yours.is_unspecified() {
                        let lease = stored.take().expect("stored before the answer");
                        assert_eq!(lease.address, reply.yours);
                        // Whoever gets a new address gives up the old one.
                        known.retain(|_, (client, _)| *client != message.client);
                        known.insert(lease.address, (lease.client, lease.until));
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
