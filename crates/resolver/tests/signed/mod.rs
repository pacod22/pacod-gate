//! A small DNS tree with signatures. They are made here and not by the crate `domain`, so that the
//! validator is not checked against itself.
#![allow(dead_code, reason = "not every test program uses everything")]

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use pacod_gate_wire::{Builder, HEADER, Name, Query};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};

pub const DAY: i64 = 86_400;
pub const ADDRESS: [u8; 4] = [192, 0, 2, 7];
const TTL: u32 = 300;
const A: u16 = 1;
const NS: u16 = 2;
const CNAME: u16 = 5;
const SOA: u16 = 6;
const DS: u16 = 43;
const RRSIG: u16 = 46;
const NSEC: u16 = 47;
const DNSKEY: u16 = 48;

/// What is wrong with a zone.
#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Good,
    /// No signatures, and the parent proves it.
    Unsigned,
    /// The parent says that there are signatures, but there are none.
    Missing,
    /// The signatures of addresses are damaged.
    Damaged,
    /// The key is not the one that the parent names.
    WrongKey,
    Expired,
    Early,
    /// Everything is right, but the algorithm is Ed25519.
    Modern,
}

enum Key {
    P256(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

const ZONES: [(&str, State); 9] = [
    (".", State::Good),
    ("good", State::Good),
    ("plain", State::Unsigned),
    ("missing", State::Missing),
    ("damaged", State::Damaged),
    ("wrongkey", State::WrongKey),
    ("expired", State::Expired),
    ("early", State::Early),
    ("modern", State::Modern),
];

struct Zone {
    name: Name,
    state: State,
    key: Key,
}

pub struct World {
    pub address: SocketAddr,
    /// The DS record of the root zone.
    pub anchor: String,
    /// Queries by name and type.
    pub asked: Arc<Mutex<HashMap<(String, u16), usize>>>,
    pub total: Arc<AtomicUsize>,
    /// So many of the next queries for this type get no answer.
    pub lost: Arc<Mutex<(u16, usize)>>,
}

type Set = (Name, u16, Vec<Vec<u8>>);

impl World {
    /// All signatures are made as if it were so many seconds later.
    pub fn new(later: i64) -> World {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_secs() as i64 + later;
        let zone = |(name, state): (&str, State)| {
            let random = SystemRandom::new();
            let key = if state == State::Modern {
                let key = Ed25519KeyPair::generate_pkcs8(&random).expect("a key");
                Key::Ed25519(Ed25519KeyPair::from_pkcs8(key.as_ref()).expect("a key"))
            } else {
                let kind = &ECDSA_P256_SHA256_FIXED_SIGNING;
                let key = EcdsaKeyPair::generate_pkcs8(kind, &random).expect("a key");
                Key::P256(EcdsaKeyPair::from_pkcs8(kind, key.as_ref(), &random).expect("a key"))
            };
            Zone { name: name_of(name), state, key }
        };
        let zones: Vec<Zone> = ZONES.into_iter().map(zone).collect();
        let digest: String = zones[0].ds()[4..].iter().map(|byte| format!("{byte:02X}")).collect();
        let anchor = format!(". IN DS {} 13 2 {digest}", zones[0].tag());
        let socket = UdpSocket::bind("127.0.0.1:0").expect("a socket");
        let address = socket.local_addr().expect("an address");
        let (asked, total): (Arc<Mutex<HashMap<_, _>>>, Arc<AtomicUsize>) = Default::default();
        let lost: Arc<Mutex<(u16, usize)>> = Arc::default();
        let (seen, count, lose) = (asked.clone(), total.clone(), lost.clone());
        thread::spawn(move || {
            let mut buffer = [0; 1500];
            while let Ok((length, client)) = socket.recv_from(&mut buffer) {
                let query = Query::parse(&buffer[..length]).expect("valid");
                let (name, qtype) = (query.question.name, query.question.qtype);
                *seen.lock().expect("no panic").entry((name.to_string(), qtype)).or_default() += 1;
                count.fetch_add(1, Ordering::SeqCst);
                {
                    let mut lose = lose.lock().expect("no panic");
                    if lose.0 == qtype && lose.1 > 0 {
                        lose.1 -= 1;
                        continue;
                    }
                }
                let signed = query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
                let (code, sections) = answer(&zones, &name, qtype);
                let mut out = [0; 4000];
                let question = &buffer[HEADER..query.question.end];
                // Says "authentic", which nobody may believe.
                let mut builder = Builder::new(&mut out, query.header.id, 0x81a0 | code, question).expect("room");
                for (section, zone, sets) in sections {
                    for (owner, rtype, data) in sets {
                        for data in &data {
                            builder.record(section, &owner, rtype, 1, TTL, |out| out.bytes(data)).expect("room");
                        }
                        let zone = &zones[zone];
                        if signed && !matches!(zone.state, State::Unsigned | State::Missing) {
                            let signature = zone.sign(&owner, rtype, &data, now);
                            builder.record(section, &owner, RRSIG, 1, TTL, |out| out.bytes(&signature)).expect("room");
                        }
                    }
                }
                let length = builder.finish();
                socket.send_to(&out[..length], client).expect("sent");
            }
        });
        World { address, anchor, asked, total, lost }
    }
}

pub fn name_of(text: &str) -> Name {
    if text == "." { Name::ROOT } else { Name::from_text(text).expect("valid") }
}

/// The response code, and for each section its number, the zone that signs it, and its records.
fn answer(zones: &[Zone], name: &Name, qtype: u16) -> (u16, Vec<(usize, usize, Vec<Set>)>) {
    let zone_of = |name: &Name| (1..zones.len()).find(|zone| name.is_within(&zones[*zone].name)).unwrap_or(0);
    let mut zone = zone_of(name);
    if qtype == DS && *name == zones[zone].name {
        zone = 0;
    }
    let text = name.to_string();
    let first = text.split('.').next().expect("a label");
    let apex = zones.iter().position(|zone| zone.name == *name);
    let data = match (qtype, apex) {
        (DNSKEY, Some(apex)) => vec![zones[apex].dnskey()],
        (DS, Some(child @ 1..)) if zones[child].state != State::Unsigned => vec![zones[child].ds()],
        (A, None) if matches!(first, "www" | "time" | "new") => vec![ADDRESS.to_vec()],
        _ => Vec::new(),
    };
    if !data.is_empty() {
        return (0, vec![(1, zone, vec![(*name, qtype, data)])]);
    }
    let target = match first {
        "alias" => Some("www.good"),
        "cross" => Some("www.plain"),
        "danger" => Some("www.damaged"),
        _ => None,
    };
    if let Some(target) = target.map(name_of).filter(|_| qtype == A) {
        let alias = (*name, CNAME, vec![target.as_bytes().to_vec()]);
        return (0, vec![(1, zone, vec![alias]), (1, zone_of(&target), vec![(target, A, vec![ADDRESS.to_vec()])])]);
    }
    let owner = zones[zone].name;
    let soa = (owner, SOA, vec![[&[0, 0][..], &[0, 0, 0, 1].repeat(4), &TTL.to_be_bytes()].concat()]);
    if first == "nx" {
        // From the zone itself to a name after all others.
        let next = name_of(&if zone == 0 { "zz".into() } else { format!("zz.{owner}") });
        let proof = (owner, NSEC, vec![nsec(&next, &[NS, SOA, RRSIG, NSEC, DNSKEY])]);
        return (3, vec![(2, zone, vec![soa, proof])]);
    }
    // "forged": the proof is missing, although the zone has signatures.
    if first == "forged" {
        return (0, vec![(1, 2, vec![(*name, A, vec![ADDRESS.to_vec()])])]);
    }
    let types: &[u16] = match apex {
        Some(0) => &[NS, SOA, RRSIG, NSEC, DNSKEY],
        // The side of the parent.
        Some(_) => &[NS, RRSIG, NSEC],
        None => &[A, RRSIG, NSEC],
    };
    let mut next = vec![1, 0];
    next.extend(name.as_bytes());
    let proof = [&next[..], &bitmap(types)].concat();
    (0, vec![(2, zone, vec![soa, (*name, NSEC, vec![proof])])])
}

fn nsec(next: &Name, types: &[u16]) -> Vec<u8> {
    [next.as_bytes(), &bitmap(types)].concat()
}

/// All types here are below 256.
fn bitmap(types: &[u16]) -> Vec<u8> {
    let mut bits = vec![0; usize::from(types.iter().max().expect("a type") / 8) + 1];
    for rtype in types {
        bits[usize::from(rtype / 8)] |= 0x80 >> (rtype % 8);
    }
    [&[0, bits.len() as u8][..], &bits].concat()
}

impl Zone {
    fn dnskey(&self) -> Vec<u8> {
        let key = match &self.key {
            // Without the byte that says "not compressed".
            Key::P256(key) => &key.public_key().as_ref()[1..],
            Key::Ed25519(key) => key.public_key().as_ref(),
        };
        [&[1, 1, 3, self.algorithm()][..], key].concat()
    }

    fn algorithm(&self) -> u8 {
        match self.key {
            Key::P256(_) => 13,
            Key::Ed25519(_) => 15,
        }
    }

    /// RFC 4034, appendix B.
    fn tag(&self) -> u16 {
        let sum: u32 =
            (0..).zip(self.dnskey()).map(|(at, byte)| u32::from(byte) << if at % 2 == 0 { 8 } else { 0 }).sum();
        (sum + (sum >> 16)) as u16
    }

    fn ds(&self) -> Vec<u8> {
        let hash = ring::digest::digest(&ring::digest::SHA256, &[self.name.as_bytes(), &self.dnskey()].concat());
        let mut digest = hash.as_ref().to_vec();
        if self.state == State::WrongKey {
            digest[0] ^= 1;
        }
        [&self.tag().to_be_bytes()[..], &[self.algorithm(), 2], &digest].concat()
    }

    /// RFC 4034, section 3.1.8.1. Every set here has one record, so there is no order.
    fn sign(&self, owner: &Name, rtype: u16, data: &[Vec<u8>], now: i64) -> Vec<u8> {
        // Keys are right even in broken zones, so that only the last step fails.
        let (begin, end) = match self.state {
            State::Expired if rtype != DNSKEY => (now - 40 * DAY, now - 10 * DAY),
            State::Early if rtype != DNSKEY => (now + 10 * DAY, now + 40 * DAY),
            _ => (now - DAY, now + 30 * DAY),
        };
        let labels = owner.to_string().split('.').filter(|label| !label.is_empty()).count() as u8;
        let mut signature = rtype.to_be_bytes().to_vec();
        signature.extend([self.algorithm(), labels]);
        signature.extend(TTL.to_be_bytes());
        signature.extend((end as u32).to_be_bytes());
        signature.extend((begin as u32).to_be_bytes());
        signature.extend(self.tag().to_be_bytes());
        signature.extend(self.name.as_bytes());
        let mut signed = signature.clone();
        for data in data {
            signed.extend(owner.as_bytes());
            signed.extend([rtype.to_be_bytes(), [0, 1]].concat());
            signed.extend(TTL.to_be_bytes());
            signed.extend((data.len() as u16).to_be_bytes());
            signed.extend(data);
        }
        match &self.key {
            Key::P256(key) => signature.extend(key.sign(&SystemRandom::new(), &signed).expect("signed").as_ref()),
            Key::Ed25519(key) => signature.extend(key.sign(&signed).as_ref()),
        }
        if self.state == State::Damaged && rtype == A {
            *signature.last_mut().expect("a signature") ^= 1;
        }
        signature
    }
}
