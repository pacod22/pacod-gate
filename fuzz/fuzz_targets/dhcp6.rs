//! Messages of devices over IPv6: questions for a router and for settings. And prefixes that come and go.
#![no_main]

use std::collections::HashMap;
use std::net::Ipv6Addr;

use libfuzzer_sys::fuzz_target;
use pacod_gate_dhcp::advert::{Advert, MAX_PREFIXES, Prefix, Prefixes, is_solicitation};
use pacod_gate_dhcp::stateless::answer;

const LINK: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];

fuzz_target!(|bytes: &[u8]| {
    if is_solicitation(bytes, LINK, 255) {
        assert!(bytes[0] == 133 && bytes.len() % 8 == 0);
    }
    assert!(!is_solicitation(bytes, LINK, 254));
    if let Some(reply) = answer(bytes, MAC, &[LINK], Some("home.arpa")) {
        assert!(bytes[0] == 11 && reply[0] == 7 && reply[1..4] == bytes[1..4]);
        // The identifier of the device, at most 130 bytes, and the settings.
        assert!(reply.len() <= 4 + 134 + 14 + 20 + 15 + 8);
        // An answer is no question.
        assert!(answer(&reply, MAC, &[LINK], None).is_none());
    }
    let mut prefixes = Prefixes::default();
    let mut now = 1_800_000_000;
    // Until when devices would use a prefix at most.
    let mut promised: HashMap<Ipv6Addr, i64> = HashMap::new();
    for step in bytes.chunks_exact(4) {
        now += i64::from(step[0]) * 16;
        // Some of eight prefixes are there, one of them with an end.
        let present = (0..8).filter(|at| step[1] >> at & 1 != 0).map(|at| {
            let valid = if step[2] % 8 == at { u32::from(step[3]) * 64 } else { u32::MAX };
            Prefix::of([0x2001, 0xdb8, 0, u16::from(at), 0, 0, 0, 1].into(), valid / 2, valid)
        });
        let present: Vec<_> = present.collect();
        let (told, _) = prefixes.update(present.iter().copied(), now);
        assert!(told.len() <= MAX_PREFIXES);
        for prefix in &told {
            assert!(prefix.preferred <= prefix.valid && (1..=5400).contains(&prefix.valid));
            let is_there = present.iter().any(|one| one.prefix == prefix.prefix && one.preferred > 0);
            assert_eq!(prefix.preferred > 0, is_there);
            let until = now + i64::from(prefix.valid);
            promised.entry(prefix.prefix).and_modify(|old| *old = until.max(*old)).or_insert(until);
        }
        // As long as a device could still use a prefix, it hears about it.
        for (prefix, until) in &promised {
            assert!(*until <= now || told.iter().any(|one| one.prefix == *prefix));
        }
        let advert = Advert { mac: MAC, dns: &[LINK], domain: Some("home.arpa"), prefixes: &told, is_last: false };
        let advert = advert.write();
        assert!(advert.len() <= 1240 && advert.len() % 8 == 0 && advert[6..8] == [0, 0]);
    }
});
