//! Own records, redirections, forwarded zones and hidden zones on the running server.
#![forbid(unsafe_code)]

mod common;

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use common::{Fake, exchange, records, request, upstream};
use pacod_gate_dns::{DeviceNames, Network, Server, Settings};
use pacod_gate_policy::{
    Action, BlockAnswer, Compiler, Group, Policy, RecordData, Rule, SafeSearch, Target, Types, Zone,
};
use pacod_gate_qlog::{Cause, Level, Log, Status, files, read_file};
use pacod_gate_wire::{Builder, HEADER, Header, Name, Query, qtype};

const OPEN: Group = Group { allow: 0, block: 1, default: Action::Allow, answer: BlockAnswer::Null };
const ALL: [u64; 4] = [1, 0, 0, 0];
const TYPES: [u16; 14] = [1, 2, 5, 6, 12, 15, 16, 28, 33, 43, 48, 64, 65, 255];

fn name(text: &str) -> Name {
    Name::from_text(text).expect("a valid name")
}

fn policy(group: Group, fill: impl FnOnce(&mut Compiler)) -> Arc<Policy> {
    static NUMBER: AtomicU32 = AtomicU32::new(0);
    let number = NUMBER.fetch_add(1, Ordering::Relaxed);
    let path: PathBuf = std::env::temp_dir().join(format!("pacod-gate-local-{}-{number}", std::process::id()));
    let mut compiler = Compiler::new(group);
    fill(&mut compiler);
    compiler.write(&path).expect("written");
    let policy = Policy::open(&path).expect("sound");
    std::fs::remove_file(&path).expect("removed");
    Arc::new(policy)
}

fn settings(upstream: &Fake, policy: Option<Arc<Policy>>) -> Settings {
    Settings {
        listen: vec!["127.0.0.1:0".parse().expect("an address")],
        upstream: vec![upstream.address.into()],
        rate: 0,
        policy,
        ..Settings::default()
    }
}

fn start(upstream: &Fake, policy: Option<Arc<Policy>>) -> Server {
    Server::start(&settings(upstream, policy)).expect("the server starts")
}

fn ask(server: &Server, text: &str, qtype: u16) -> Vec<u8> {
    let mut query = request(text, 1, Some(1232));
    let end = Query::parse(&query).expect("valid").question.end;
    query[end - 4..end - 2].copy_from_slice(&qtype.to_be_bytes());
    exchange(server, &query)
}

/// Response code, then type and data of each record, names written out.
fn content(reply: &[u8]) -> (u8, Vec<(u16, String)>) {
    let data = records(reply).into_iter().map(|record| {
        let data = match record.rtype {
            1 => Ipv4Addr::from(*reply[record.data].first_chunk().expect("four bytes")).to_string(),
            5 | 12 => Name::parse(reply, record.data.start).expect("a name").0.to_string(),
            _ => format!("{:?}", &reply[record.data]),
        };
        (record.rtype, data)
    });
    (Header::parse(reply).expect("a header").rcode(), data.collect())
}

fn addresses(last: u8) -> Fake {
    upstream(move |query, _| {
        let parsed = Query::parse(query).expect("valid");
        let mut out = vec![0; 1000];
        let question = &query[HEADER..parsed.question.end];
        let mut builder = Builder::new(&mut out, parsed.header.id, 0x8180, question).expect("room");
        let owner = parsed.question.name;
        // Names that start with "to-" lead to what follows, with "--" for a dot.
        let label = owner.labels().next().map(|label| String::from_utf8_lossy(label).into_owned()).unwrap_or_default();
        let target = label.strip_prefix("to-").map(|target| name(&target.replace("--", ".")));
        if let Some(target) = target {
            builder.record(1, &owner, 5, 1, 300, |data| data.name(&target)).expect("room");
            builder.record(1, &target, 1, 1, 300, |data| data.bytes(&[198, 51, 100, last])).expect("room");
        } else if parsed.question.qtype == 1 {
            builder.record(1, &owner, 1, 1, 300, |data| data.bytes(&[198, 51, 100, last])).expect("room");
        } else {
            // A lasting answer for every type: the test checks where it comes from.
            let data = match parsed.question.qtype {
                2 | 5 | 12 => &[0; 1][..],
                6 => &[0; 22],
                15 => &[0; 3],
                28 => &[0x26, 0x20, 0, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfe],
                33 => &[0; 7],
                64 | 65 => &[0, 1, 0],
                _ => &[0; 4],
            };
            builder.record(1, &owner, parsed.question.qtype, 1, 300, |builder| builder.bytes(data)).expect("room");
        }
        let length = builder.finish();
        out.truncate(length);
        vec![out]
    })
}

fn record(compiler: &mut Compiler, owner: &str, rtype: &str, data: &str) {
    compiler.add_record(&name(owner), RecordData::parse(rtype, data).expect("valid"), 300);
}

fn zone(name_: &str, groups: u64) -> Zone {
    Zone { name: name(name_), reverse: Vec::new(), groups: [groups, 0, 0, 0], public: false, forward: None }
}

/// Work package 2.4: A, AAAA, CNAME and HTTPS queries agree about where a redirected name leads.
#[test]
fn redirections_are_consistent() {
    let fake = addresses(1);
    let server = start(
        &fake,
        Some(policy(OPEN, |compiler| {
            let own = Target::Address(Some([192, 0, 2, 7].into()), None);
            compiler.add_redirect(&name("old.example"), true, ALL, own);
            compiler.add_redirect(&name("wiki.example"), false, ALL, Target::Name(name("new.wiki.example")));
            compiler.add_redirect(&name("loop.example"), true, ALL, Target::Name(name("safe.loop.example")));
            compiler.add_redirect(&name("self.example"), true, ALL, Target::Name(name("self.example")));
            compiler.add_redirect(&name("bad.example"), false, ALL, Target::Name(name("listed.example")));
            compiler.add(0, &name("listed.example"), true);
            compiler.add(0, &name("wiki.example"), false);
            compiler.add_safe_search(ALL, SafeSearch::Search);
        })),
    );
    let get = |text, qtype| content(&ask(&server, text, qtype));
    let a = |address: &str| (1, address.to_string());
    let cname = |target: &str| (5, target.to_string());
    for text in ["old.example", "a.b.old.example"] {
        assert_eq!(get(text, 1), (0, vec![a("192.0.2.7")]));
        for other in [28, 5, 64, 65] {
            assert_eq!(get(text, other), (0, vec![]), "type {other}");
        }
    }
    // Before the block list, and only for the name itself.
    assert_eq!(get("wiki.example", 1), (0, vec![cname("new.wiki.example"), a("198.51.100.1")]));
    assert_eq!(get("wiki.example", 5), (0, vec![cname("new.wiki.example")]));
    for other in [28, 65] {
        let (code, found) = get("wiki.example", other);
        assert_eq!((code, &found[0], found[1].0), (0, &cname("new.wiki.example"), other));
    }
    assert_eq!(get("x.wiki.example", 1), (0, vec![a("198.51.100.1")]));
    // The target is itself below the redirected name.
    assert_eq!(get("loop.example", 1), (0, vec![cname("safe.loop.example"), a("198.51.100.1")]));
    // Everything below the name leads to the name, which itself is answered as usual.
    assert_eq!(get("x.self.example", 1), (0, vec![cname("self.example"), a("198.51.100.1")]));
    assert_eq!(get("self.example", 1), (0, vec![a("198.51.100.1")]));
    assert_eq!(get("bad.example", 1), (0, vec![a("0.0.0.0")]), "a blocked target blocks");
    assert_eq!(get("www.google.co.uk", 1).1[0], cname("forcesafesearch.google.com"));
    // Mail and other services of the name stay as they are.
    assert_eq!(get("duckduckgo.com", 15).1[0].0, 15);
    // The second time from the cache, with the same content.
    assert_eq!(get("wiki.example", 1), (0, vec![cname("new.wiki.example"), a("198.51.100.1")]));
}

#[test]
fn safe_search_works_in_a_strict_group_and_own_redirections_win() {
    let fake = addresses(1);
    let strict = Group { default: Action::Block, answer: BlockAnswer::NxDomain, ..OPEN };
    let server = start(
        &fake,
        Some(policy(strict, |compiler| {
            compiler.add_safe_search(ALL, SafeSearch::Search);
            compiler.add_redirect(&name("www.bing.com"), false, ALL, Target::Name(name("own.example")));
        })),
    );
    let first = |text| content(&ask(&server, text, 1));
    assert_eq!(first("www.google.com").1[0].1, "forcesafesearch.google.com");
    assert_eq!(first("www.google.com").1[1].1, "198.51.100.1");
    assert_eq!(first("www.bing.com").1[0].1, "own.example");
    assert_eq!(first("google.com").0, 3, "all else stays blocked");
}

#[test]
fn own_records_answer_and_lead_on() {
    let fake = addresses(1);
    let server = start(
        &fake,
        Some(policy(OPEN, |compiler| {
            compiler.add_zone(Zone {
                reverse: vec![("192.168.1.0".parse().expect("an address"), 24)],
                ..zone("home.arpa", 1)
            });
            record(compiler, "nas.home.arpa", "A", "192.168.1.5");
            record(compiler, "nas.home.arpa", "A", "192.168.1.6");
            record(compiler, "web.home.arpa", "CNAME", "nas.home.arpa");
            record(compiler, "out.home.arpa", "CNAME", "www.example");
            record(compiler, "ads.home.arpa", "CNAME", "listed.example");
            record(compiler, "gone.home.arpa", "CNAME", "nothing.home.arpa");
            record(compiler, "one.home.arpa", "CNAME", "two.home.arpa");
            record(compiler, "two.home.arpa", "CNAME", "one.home.arpa");
            record(compiler, "_ldap._tcp.home.arpa", "SRV", "0 5 389 nas.home.arpa");
            record(compiler, "public.example", "A", "192.0.2.9");
            compiler.add(0, &name("listed.example"), true);
            compiler.add(0, &name("home.arpa"), true);
        })),
    );
    let get = |text, qtype| content(&ask(&server, text, qtype));
    let a = |address: &str| (1, address.to_string());
    let cname = |target: &str| (5, target.to_string());
    let both = [a("192.168.1.5"), a("192.168.1.6")];
    assert_eq!(get("NAS.home.arpa", 1), (0, both.to_vec()), "block lists do not apply to a local zone");
    assert_eq!(get("nas.home.arpa", 28), (0, vec![]));
    assert_eq!(get("nothing.home.arpa", 1), (3, vec![]));
    assert_eq!(get("web.home.arpa", 1), (0, [&[cname("nas.home.arpa")], &both[..]].concat()));
    assert_eq!(get("web.home.arpa", 5), (0, vec![cname("nas.home.arpa")]));
    assert_eq!(get("gone.home.arpa", 1), (3, vec![cname("nothing.home.arpa")]));
    assert_eq!(get("one.home.arpa", 1).0, 2, "a circle ends");
    assert_eq!(get("_tcp.home.arpa", 1), (0, vec![]), "a name exists if one below it does");
    assert_eq!(get("home.arpa", 1), (0, vec![]));
    assert_eq!(get("5.1.168.192.in-addr.arpa", 12), (0, vec![(12, "nas.home.arpa".into())]));
    assert_eq!(get("7.1.168.192.in-addr.arpa", 12), (3, vec![]));
    assert_eq!(fake.udp.load(Ordering::SeqCst), 0, "all of this stays here");

    assert_eq!(get("out.home.arpa", 1), (0, vec![cname("www.example"), a("198.51.100.1")]));
    assert_eq!(get("ads.home.arpa", 1), (0, vec![a("0.0.0.0")]));
    // A record without a zone: the name is answered here for all types, names below it are not.
    assert_eq!(get("public.example", 1), (0, vec![a("192.0.2.9")]));
    assert_eq!(get("public.example", 28), (0, vec![]));
    assert_eq!(get("sub.public.example", 1), (0, vec![a("198.51.100.1")]));
}

/// Work package 2.10: no query for a local zone reaches the public upstream.
#[test]
fn local_names_never_reach_the_public_upstream() {
    let (public, office) = (addresses(1), addresses(2));
    let filled = policy(OPEN, |compiler| {
        compiler.add_zone(Zone {
            forward: Some(office.address),
            reverse: vec![("10.9.0.0".parse().expect("an address"), 16)],
            ..zone("office.example", 1)
        });
        compiler.add_zone(zone("corp.example", 1));
        record(compiler, "own.office.example", "A", "192.0.2.3");
        record(compiler, "app.corp.example", "A", "192.0.2.4");
    });
    let names = [
        "nas.home.arpa",
        "home.arpa",
        "x.internal",
        "printer",
        "printer.local",
        "1.1.168.192.in-addr.arpa",
        "1.0.d.f.ip6.arpa",
    ];
    for policy in [None, Some(filled.clone())] {
        let server = start(&public, policy);
        for (text, qtype) in names.iter().flat_map(|text| TYPES.map(|qtype| (text, qtype))) {
            // Validating clients need these about top-level domains.
            if !(*text == "printer" && matches!(qtype, 2 | 6 | 43 | 48)) {
                assert_eq!(content(&ask(&server, text, qtype)), (3, vec![]), "{text} {qtype}");
            }
        }
    }
    let server = start(&public, Some(filled));
    for text in ["a.office.example", "office.example", "1.2.9.10.in-addr.arpa"] {
        assert_eq!(content(&ask(&server, text, 1)), (0, vec![(1, "198.51.100.2".into())]), "{text}");
    }
    assert_eq!(content(&ask(&server, "own.office.example", 1)).1[0].1, "192.0.2.3", "own records come first");
    assert_eq!(content(&ask(&server, "x.corp.example", 1)), (3, vec![]));
    // The server of a zone may point to a zone of this program.
    let (code, found) = content(&ask(&server, "to-app--corp--example.office.example", 1));
    assert_eq!((code, &found[1].1[..]), (0, "192.0.2.4"));
    assert_eq!(public.udp.load(Ordering::SeqCst), 0);
    // If the server of a zone is silent, nobody else is asked.
    office.silent.store(true, Ordering::SeqCst);
    assert_eq!(content(&ask(&server, "new.office.example", 1)).0, 2);
    assert_eq!(public.udp.load(Ordering::SeqCst), 0);
    // A public name cannot lead into a local zone, not even a visible one.
    let expected = (3, vec![(5, "app.corp.example".to_string())]);
    assert_eq!(content(&ask(&server, "to-app--corp--example.evil.example", 1)), expected);
}

/// Work package 2.10: a hidden zone gives the same bytes as a missing one, for every type.
#[test]
fn a_hidden_zone_looks_like_a_missing_one() {
    let public = addresses(1);
    let make = |hidden: bool| {
        policy(OPEN, |compiler| {
            let managed = compiler.add_group(OPEN).expect("room");
            assert_eq!(managed, 1);
            compiler.add_zone(Zone {
                reverse: vec![("192.168.1.0".parse().expect("an address"), 24)],
                ..zone("home.arpa", 0b11)
            });
            record(compiler, "nas.home.arpa", "A", "192.168.1.5");
            record(compiler, "alias.home.arpa", "CNAME", "db.deep.lab.home.arpa");
            if hidden {
                compiler.add_zone(zone("deep.lab.home.arpa", 0b10));
                record(compiler, "db.deep.lab.home.arpa", "A", "192.168.1.9");
                record(compiler, "db.deep.lab.home.arpa", "TXT", "secret");
                // The same address has a visible and a hidden name.
                record(compiler, "too.deep.lab.home.arpa", "A", "192.168.1.5");
                record(compiler, "8.1.168.192.in-addr.arpa", "PTR", "db.deep.lab.home.arpa");
            }
        })
    };
    let (hidden, missing) = (start(&public, Some(make(true))), start(&public, Some(make(false))));
    let names = [
        "deep.lab.home.arpa",
        "db.deep.lab.home.arpa",
        "x.deep.lab.home.arpa",
        "lab.home.arpa",
        "alias.home.arpa",
        "home.arpa",
        "nas.home.arpa",
        "5.1.168.192.in-addr.arpa",
        "8.1.168.192.in-addr.arpa",
        "9.1.168.192.in-addr.arpa",
        "1.168.192.in-addr.arpa",
        "to-db--deep--lab--home--arpa.example",
    ];
    // The second round finds the public answer in the cache.
    for _ in 0..2 {
        for text in names {
            for qtype in TYPES {
                let (one, mut two) = (ask(&hidden, text, qtype), ask(&missing, text, qtype));
                // Only this name has a public answer, whose lifetime gets shorter in the cache. A second
                // can end between the two questions.
                if text.starts_with("to-") && one.len() == two.len() {
                    for at in records(&one).iter().map(|record| record.data.start - 6) {
                        let ttl = |reply: &[u8]| u32::from_be_bytes(*reply[at..].first_chunk().expect("a lifetime"));
                        if ttl(&one).abs_diff(ttl(&two)) == 1 {
                            two[at..at + 4].copy_from_slice(&one[at..at + 4]);
                        }
                    }
                }
                assert_eq!(one, two, "{text} {qtype}");
            }
        }
    }
    let shown = make(true);
    let see = |text: &str, qtype| shown.route(1, &name(text), qtype, true);
    for text in ["db.deep.lab.home.arpa", "lab.home.arpa", "9.1.168.192.in-addr.arpa"] {
        assert!(matches!(see(text, 1), pacod_gate_policy::Route::Local { .. }), "{text} is there for others");
    }
}

fn devices(zone: u32, all: &[(&str, [u8; 4])]) -> Option<Arc<DeviceNames>> {
    let mut names = DeviceNames::new(zone);
    for (text, address) in all {
        assert!(names.add(name(text), (*address).into(), None), "{text}");
    }
    Some(Arc::new(names))
}

/// Work package 7.5: names of devices in their zone, behind all own records.
#[test]
fn devices_have_names_but_take_none_away() {
    let (public, office) = (addresses(1), addresses(2));
    let policy = policy(OPEN, |compiler| {
        compiler.add_zone(zone("first.example", 1));
        compiler
            .add_zone(Zone { reverse: vec![("192.168.1.0".parse().expect("an address"), 24)], ..zone("home.arpa", 1) });
        compiler.add_zone(zone("sub.home.arpa", 1));
        compiler.add_zone(Zone { forward: Some(office.address), ..zone("office.example", 1) });
        record(compiler, "nas.home.arpa", "A", "192.168.1.5");
        record(compiler, "text.home.arpa", "TXT", "only this");
        record(compiler, "_http._tcp.radio.home.arpa", "SRV", "0 0 80 radio.home.arpa");
        record(compiler, "alias.home.arpa", "CNAME", "tv.home.arpa");
        record(compiler, "7.1.168.192.in-addr.arpa", "PTR", "own.home.arpa");
    });
    let settings = settings(&public, Some(policy));
    let server = Server::start(&settings).expect("the server starts");
    assert_eq!(content(&ask(&server, "tv.home.arpa", 1)).0, 3, "nobody has a name yet");
    let names = devices(
        1,
        &[
            ("tv.home.arpa", [192, 168, 1, 100]),
            ("radio.home.arpa", [192, 168, 1, 101]),
            // All of them exist already.
            ("nas.home.arpa", [192, 168, 1, 102]),
            ("text.home.arpa", [192, 168, 1, 103]),
            ("other.home.arpa", [192, 168, 1, 7]),
            ("sub.home.arpa", [192, 168, 1, 104]),
            ("far.home.arpa", [10, 0, 0, 1]),
        ],
    );
    server.handle().name_devices(names.clone());
    let one = |rtype: u16, data: &str| (0, vec![(rtype, data.to_string())]);
    assert_eq!(content(&ask(&server, "tv.home.arpa", 1)), one(1, "192.168.1.100"));
    assert_eq!(content(&ask(&server, "TV.Home.Arpa", 1)), one(1, "192.168.1.100"));
    for qtype in TYPES.into_iter().filter(|qtype| ![1, 255].contains(qtype)) {
        assert_eq!(content(&ask(&server, "tv.home.arpa", qtype)), (0, vec![]), "it exists: {qtype}");
    }
    assert_eq!(content(&ask(&server, "100.1.168.192.in-addr.arpa", 12)), one(12, "tv.home.arpa"));
    assert_eq!(content(&ask(&server, "radio.home.arpa", 1)), one(1, "192.168.1.101"), "with a name below it");
    let (code, found) = content(&ask(&server, "alias.home.arpa", 1));
    assert_eq!((code, &found[1]), (0, &(1, "192.168.1.100".into())), "an own CNAME can lead to a device");
    // Own records win, also for other types.
    assert_eq!(content(&ask(&server, "nas.home.arpa", 1)), one(1, "192.168.1.5"));
    assert_eq!(content(&ask(&server, "text.home.arpa", 1)), (0, vec![]));
    assert_eq!(content(&ask(&server, "7.1.168.192.in-addr.arpa", 12)), one(12, "own.home.arpa"));
    assert_eq!(content(&ask(&server, "sub.home.arpa", 1)), (0, vec![]), "another zone has this name");
    for text in ["x.tv.home.arpa", "tv.sub.home.arpa"] {
        assert_eq!(content(&ask(&server, text, 1)).0, 3, "{text}");
    }
    assert_eq!(content(&ask(&server, "1.0.0.10.in-addr.arpa", 12)).0, 3, "a network without `reverse`");
    // A public name cannot lead to a device, but the server of an own zone can.
    let expected = (3, vec![(5, "tv.home.arpa".to_string())]);
    assert_eq!(content(&ask(&server, "to-tv--home--arpa.evil.example", 1)), expected);
    let (code, found) = content(&ask(&server, "to-tv--home--arpa.office.example", 1));
    assert_eq!((code, &found[1].1[..]), (0, "192.168.1.100"));
    // The names come with the settings, and go with them.
    server.handle().activate(&Settings { names, ..settings.clone() }).expect("right");
    assert_eq!(content(&ask(&server, "tv.home.arpa", 1)), one(1, "192.168.1.100"));
    server.handle().pause(Vec::new());
    assert_eq!(content(&ask(&server, "tv.home.arpa", 1)), one(1, "192.168.1.100"));
    server.handle().activate(&settings).expect("right");
    assert_eq!(content(&ask(&server, "tv.home.arpa", 1)).0, 3);
}

/// Work package 7.5: names of devices are as visible as their zone.
#[test]
fn hidden_devices_look_like_missing_ones() {
    let public = addresses(1);
    let policy = policy(OPEN, |compiler| {
        compiler.add_group(OPEN).expect("room");
        // Everybody sees the reverse names, but not the zone with the devices.
        let reverse = vec![("192.168.1.0".parse().expect("an address"), 24)];
        compiler.add_zone(Zone { reverse, ..zone("home.arpa", 0b11) });
        compiler.add_zone(zone("lab.home.arpa", 0b10));
        record(compiler, "alias.home.arpa", "CNAME", "tv.lab.home.arpa");
    });
    let settings = settings(&public, Some(policy));
    let missing = Server::start(&settings).expect("the server starts");
    let names = devices(1, &[("tv.lab.home.arpa", [192, 168, 1, 100])]);
    let hidden = Server::start(&Settings { names, ..settings }).expect("the server starts");
    for text in ["tv.lab.home.arpa", "100.1.168.192.in-addr.arpa", "alias.home.arpa", "to-tv--lab--home--arpa.arpa"] {
        for qtype in TYPES {
            assert_eq!(ask(&hidden, text, qtype), ask(&missing, text, qtype), "{text} {qtype}");
        }
    }
}

/// Work package 7.5: a group by host name finds devices by their lease.
#[test]
fn a_group_by_the_name_of_a_device() {
    let public = addresses(1);
    for host in ["laptop", "laptop.home.arpa"] {
        let policy = policy(OPEN, |compiler| {
            let named = compiler.add_group(Group { default: Action::Block, ..OPEN }).expect("room");
            compiler.add_host(&name(host), named).expect("room");
            compiler.add_zone(zone("home.arpa", 0b11));
        });
        let server = start(&public, Some(policy));
        assert_eq!(content(&ask(&server, "a.example", 1)), (0, vec![(1, "198.51.100.1".into())]));
        server.handle().name_devices(devices(0, &[("laptop.home.arpa", [127, 0, 0, 1])]));
        assert_eq!(content(&ask(&server, "a.example", 1)), (0, vec![(1, "0.0.0.0".into())]), "{host}");
        server.handle().name_devices(devices(0, &[("laptop2.home.arpa", [127, 0, 0, 1])]));
        assert_eq!(content(&ask(&server, "a.example", 1)), (0, vec![(1, "198.51.100.1".into())]));
    }
}

#[test]
fn a_zone_that_also_exists_on_the_internet_shows_its_public_side() {
    let (public, office) = (addresses(1), addresses(2));
    let make = |groups| {
        policy(OPEN, |compiler| {
            compiler.add_group(OPEN).expect("room");
            compiler.add_zone(Zone { public: true, forward: Some(office.address), ..zone("corp.example", groups) });
            record(compiler, "app.corp.example", "A", "192.0.2.4");
        })
    };
    let server = start(&public, Some(make(0b10)));
    assert_eq!(content(&ask(&server, "app.corp.example", 1)).1[0].1, "198.51.100.1");
    assert_eq!(content(&ask(&server, "x.corp.example", 1)).1[0].1, "198.51.100.1");
    // Other groups: the public answer in the cache is not theirs.
    server.handle().activate(&settings(&public, Some(make(0b01)))).expect("possible");
    assert_eq!(content(&ask(&server, "app.corp.example", 1)).1[0].1, "192.0.2.4");
    assert_eq!(content(&ask(&server, "x.corp.example", 1)).1[0].1, "198.51.100.2");
    server.handle().activate(&settings(&public, Some(make(0b10)))).expect("possible");
    assert_eq!(content(&ask(&server, "x.corp.example", 1)).1[0].1, "198.51.100.1");
}

/// The order of decisions: zone, redirection, own rules, lists.
#[test]
fn the_order_of_decisions() {
    let fake = addresses(1);
    let block = Rule { groups: ALL, action: Action::Block, answer: Some(BlockAnswer::Refused) };
    let own = |last| Target::Address(Some([192, 0, 2, last].into()), None);
    let server = start(
        &fake,
        Some(policy(OPEN, |compiler| {
            compiler.add_zone(zone("corp.example", 1));
            compiler.add_zone(zone("hidden.example", 0));
            record(compiler, "a.corp.example", "A", "192.0.2.1");
            for text in ["corp.example", "hidden.example", "b.example"] {
                compiler.add_redirect(&name(text), true, ALL, own(2));
                compiler.add_rule(&name(text), true, block);
                compiler.add(0, &name(text), true);
            }
            compiler.add_regex(r"corp\.example$", Types::all(), false, block);
        })),
    );
    let get = |text| content(&ask(&server, text, qtype::A));
    assert_eq!(get("a.corp.example"), (0, vec![(1, "192.0.2.1".into())]));
    assert_eq!(get("x.corp.example"), (3, vec![]));
    assert_eq!(get("a.hidden.example"), (3, vec![]));
    assert_eq!(get("b.example"), (0, vec![(1, "192.0.2.2".into())]));
}

/// Work package 3.3: the log says what happened and why.
#[test]
fn the_log_names_status_and_cause() {
    let fake = addresses(1);
    let directory = std::env::temp_dir().join(format!("pacod-gate-dns-log-{}", std::process::id()));
    std::fs::create_dir(&directory).expect("a new directory");
    let settings =
        pacod_gate_qlog::Settings { directory: directory.clone(), level: Level::Full, days: 1, limit: 1 << 20 };
    let log = Arc::new(Log::start(settings).expect("started"));
    let filled = policy(OPEN, |compiler| {
        compiler.add_zone(zone("corp.example", 1));
        record(compiler, "a.corp.example", "A", "192.0.2.1");
        compiler.add_redirect(&name("old.example"), true, ALL, Target::Name(name("new.example")));
        let rule = Rule { groups: ALL, action: Action::Block, answer: Some(BlockAnswer::Drop) };
        compiler.add_rule(&name("silent.example"), false, rule);
        compiler.add(0, &name("listed.example"), true);
    });
    let server = Server::start(&Settings {
        listen: vec!["127.0.0.1:0".parse().expect("an address")],
        upstream: vec![fake.address.into()],
        policy: Some(filled),
        log: Some(log.clone()),
        // One query gets no answer. With two threads, the next one could overtake it in the log.
        workers: 1,
        ..Settings::default()
    })
    .expect("the server starts");
    for text in [
        "www.example",
        "www.example",
        "a.corp.example",
        "x.corp.example",
        "old.example",
        "listed.example",
        "to-listed--example.example",
        "nas.home.arpa",
    ] {
        ask(&server, text, 1);
    }
    let socket = common::client(&server);
    socket.send(&request("silent.example", 1, None)).expect("sent");
    ask(&server, "a.corp.example", 1);
    fake.silent.store(true, Ordering::SeqCst);
    ask(&server, "failing.example", 1);
    drop(server);
    drop(log);
    let mut found = Vec::new();
    for (hour, path) in files(&directory).expect("readable") {
        read_file(std::fs::File::open(path).expect("there"), hour, |record| {
            found.push((record.name.expect("a name").to_string(), record.status, record.rcode, record.cause));
            true
        })
        .expect("sound");
    }
    std::fs::remove_dir_all(&directory).expect("removed");
    let expected = [
        ("www.example", Status::Forwarded, 0, Cause::Default),
        ("www.example", Status::Cached, 0, Cause::Default),
        ("a.corp.example", Status::Local, 0, Cause::Zone(0)),
        ("x.corp.example", Status::Local, 3, Cause::Zone(0)),
        ("old.example", Status::Redirected, 0, Cause::Redirect(0)),
        ("listed.example", Status::Blocked, 0, Cause::List(0)),
        ("to-listed--example.example", Status::Blocked, 0, Cause::List(0)),
        ("nas.home.arpa", Status::Local, 3, Cause::None),
        ("silent.example", Status::Blocked, 0, Cause::Rule(0)),
        ("a.corp.example", Status::Local, 0, Cause::Zone(0)),
        ("failing.example", Status::Failed, 2, Cause::Default),
    ];
    assert_eq!(found, expected.map(|(name, status, rcode, cause)| (name.to_string(), status, rcode, cause)));
}

/// Work package 3.4: an explanation says what really happens, also during a pause.
#[test]
fn an_explanation_agrees_with_answer_and_log() {
    let fake = addresses(1);
    let directory = std::env::temp_dir().join(format!("pacod-gate-dns-explain-{}", std::process::id()));
    std::fs::create_dir(&directory).expect("a new directory");
    let log = pacod_gate_qlog::Settings { directory: directory.clone(), level: Level::Full, days: 1, limit: 1 << 20 };
    let log = Arc::new(Log::start(log).expect("started"));
    let filled = policy(Group { allow: 0b10, ..OPEN }, |compiler| {
        compiler.add_group(OPEN).expect("room");
        compiler.add_zone(zone("corp.example", 1));
        compiler.add_zone(zone("hidden.example", 0b10));
        compiler.add_zone(Zone { forward: Some(fake.address), ..zone("far.example", 1) });
        record(compiler, "a.corp.example", "A", "192.0.2.1");
        record(compiler, "alias.example", "CNAME", "listed.example");
        compiler.add_redirect(&name("old.example"), true, ALL, Target::Name(name("new.example")));
        compiler.add_redirect(&name("bad.example"), true, ALL, Target::Name(name("listed.example")));
        let rule = |action| Rule { groups: ALL, action, answer: None };
        compiler.add_rule(&name("ruled.example"), true, rule(Action::Block));
        compiler.add_rule(&name("to-listed--example.mine"), false, rule(Action::Allow));
        compiler.add_regex("^ads[0-9]", Types::all(), false, rule(Action::Block));
        compiler.add(0, &name("listed.example"), true);
        compiler.add(1, &name("good.listed.example"), true);
    });
    let mut settings = Settings { version: 3, workers: 1, log: Some(log.clone()), ..settings(&fake, Some(filled)) };
    let server = Server::start(&settings).expect("the server starts");
    let handle = server.handle();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
    let explain = |text: &str, qtype| {
        runtime.block_on(handle.explain(&name(text), qtype, [127, 0, 0, 1].into())).expect("explained")
    };
    let names = [
        "www.example",
        "a.corp.example",
        "x.corp.example",
        "x.hidden.example",
        "x.far.example",
        "to-a--corp--example.far.example",
        "to-a--corp--example.example",
        "alias.example",
        "old.example",
        "bad.example",
        "x.ruled.example",
        "ads1.example",
        "x.listed.example",
        "x.good.listed.example",
        "to-listed--example.example",
        "to-listed--example.mine",
        "nas",
    ];
    let mut expected = Vec::new();
    for paused in [false, true] {
        if paused {
            let until = std::time::Instant::now() + std::time::Duration::from_secs(600);
            settings.paused = vec![(0, until)];
            handle.activate(&settings).expect("possible");
        }
        for text in names {
            for qtype in [1, 28, 65] {
                // The first answer comes from outside, the second one and the explanation from the cache.
                ask(&server, text, qtype);
                let real = ask(&server, text, qtype);
                let explained = explain(text, qtype);
                assert_eq!(content(&explained.answer), content(&real), "{text} {qtype}");
                assert_eq!(explained.steps[0].name, name(text));
                assert_eq!((explained.version, explained.paused, explained.permitted), (3, paused, true));
                expected.push((text.to_string(), qtype, explained.status, explained.cause, 3));
            }
        }
    }
    // What blocks a name behind a CNAME record, and what does not count.
    settings.paused.clear();
    handle.activate(&settings).expect("possible");
    let step = |text| explain(text, 1).steps.pop().expect("a step");
    let last = step("to-listed--example.example");
    assert_eq!((last.name, last.overruled), (name("listed.example"), false));
    assert_eq!(last.matches.lists, [(0, name("listed.example"))]);
    assert!(step("to-listed--example.mine").overruled);
    assert_eq!(step("x.good.listed.example").matches.lists.len(), 2, "also what is overruled");
    let stranger = runtime.block_on(handle.explain(&name("www.example"), 1, [198, 51, 100, 9].into()));
    assert!(!stranger.expect("explained").permitted);

    drop((server, settings, log));
    let mut found = Vec::new();
    for (hour, path) in files(&directory).expect("readable") {
        read_file(std::fs::File::open(path).expect("there"), hour, |record| {
            let text = record.name.expect("a name").to_string();
            found.push((text, record.qtype, record.status, record.cause, record.version));
            true
        })
        .expect("sound");
    }
    std::fs::remove_dir_all(&directory).expect("removed");
    let second: Vec<_> = found.into_iter().skip(1).step_by(2).collect();
    assert_eq!(second, expected);
}

/// A pause ends by itself, concerns one group, and opens no zone.
#[test]
fn a_pause_lifts_only_blocking() {
    use std::time::{Duration, Instant};
    let fake = addresses(1);
    let filled = policy(OPEN, |compiler| {
        compiler.add_group(OPEN).expect("room");
        compiler.add_zone(zone("hidden.example", 0b10));
        compiler.add(0, &name("listed.example"), true);
        compiler.add_redirect(&name("old.example"), true, ALL, Target::Address(Some([192, 0, 2, 7].into()), None));
    });
    let server = start(&fake, Some(filled));
    let get = |text| content(&ask(&server, text, 1));
    let blocked = (0, vec![(1, "0.0.0.0".to_string())]);
    let far = Instant::now() + Duration::from_secs(600);
    assert_eq!(get("listed.example"), blocked);
    server.handle().pause(vec![(1, far)]);
    assert_eq!(get("listed.example"), blocked, "another group");
    server.handle().pause(vec![(0, far)]);
    for text in ["listed.example", "to-listed--example.example"] {
        assert_eq!(get(text).1.last().expect("an answer").1, "198.51.100.1", "{text}");
    }
    assert_eq!(get("x.hidden.example"), (3, vec![]));
    assert_eq!(get("nas"), (3, vec![]));
    assert_eq!(get("old.example").1[0].1, "192.0.2.7");
    server.handle().pause(vec![(0, Instant::now() + Duration::from_millis(100))]);
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(get("listed.example"), blocked, "over");
}

#[test]
fn servers_networks_and_limit_change_without_a_restart() {
    let (one, two) = (addresses(1), addresses(2));
    let server = start(&one, None);
    let handle = server.handle();
    let get = || content(&ask(&server, "www.example", 1)).1[0].1.clone();
    assert_eq!(get(), "198.51.100.1");
    handle.activate(&settings(&one, None)).expect("possible");
    assert_eq!((get().as_str(), one.udp.load(Ordering::SeqCst)), ("198.51.100.1", 1), "the cache stays");
    handle.activate(&settings(&two, None)).expect("possible");
    assert_eq!(get(), "198.51.100.2", "the cache was filled by the other server");

    let silent = |server: &Server| {
        let socket = common::client(server);
        socket.set_read_timeout(Some(std::time::Duration::from_millis(300))).expect("set");
        socket.send(&request("www.example", 1, None)).expect("sent");
        socket.recv(&mut [0; 600]).is_err()
    };
    assert!(!silent(&server));
    let only = Network::new([192, 0, 2, 0].into(), 24).expect("valid");
    handle.activate(&Settings { clients: vec![only], ..settings(&two, None) }).expect("possible");
    assert!(silent(&server), "this client may not ask any more");
    handle.activate(&Settings { rate: 1, workers: 1, ..settings(&two, None) }).expect("possible");
    let answered = (0..12).filter(|_| !silent(&server)).count();
    assert!((1..12).contains(&answered), "{answered}");
}
