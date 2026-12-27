//! Foreign answers, written anew.
#![forbid(unsafe_code)]

use pacod_gate_wire::{Builder, Error, HEADER, Header, Name, Question, Rebuilt, Records, patch, qtype, rebuild};
use proptest::collection::vec;
use proptest::prelude::*;

fn name(text: &str) -> Name {
    Name::from_text(text).expect("a valid name")
}

fn question(text: &str, qtype: u16) -> Vec<u8> {
    [name(text).as_bytes(), &qtype.to_be_bytes(), &[0, 1]].concat()
}

enum Data<'a> {
    Name(&'a str),
    Soa(&'a str, u32),
    Raw(&'a [u8]),
}

type Entry<'a> = (usize, &'a str, u16, u32, Data<'a>);

fn message(asked: &str, qtype: u16, flags: u16, records: &[Entry]) -> Vec<u8> {
    let mut out = vec![0; 4096];
    let mut builder = Builder::new(&mut out, 7, flags, &question(asked, qtype)).expect("room");
    for (section, owner, rtype, ttl, data) in records {
        builder
            .record(*section, &name(owner), *rtype, 1, *ttl, |builder| match data {
                Data::Name(target) => builder.name(&name(target)),
                Data::Soa(server, minimum) => {
                    builder.name(&name(server))?;
                    builder.name(&name("admin.example"))?;
                    builder.bytes(&[0; 16])?;
                    builder.bytes(&minimum.to_be_bytes())
                }
                Data::Raw(bytes) => builder.bytes(bytes),
            })
            .expect("room");
    }
    let length = builder.finish();
    out.truncate(length);
    out
}

fn run(asked: &str, qtype: u16, answer: &[u8]) -> Result<(Rebuilt, Vec<u8>), Error> {
    let wanted = Question::parse(&[&[0; HEADER][..], &question(asked, qtype)].concat()).expect("a question");
    let mut out = vec![0; 65_535];
    let rebuilt = rebuild(answer, &wanted, true, &mut out)?;
    out.truncate(rebuilt.length);
    Ok((rebuilt, out))
}

fn owners(message: &[u8]) -> Vec<(String, u16, u32)> {
    let (header, question) = (Header::parse(message).expect("a header"), Question::parse(message).expect("a question"));
    Records::after_question(message, &header, &question)
        .map(|record| record.expect("a sound record"))
        .map(|record| (record.owner.to_string(), record.rtype, record.ttl))
        .collect()
}

const IP: Data = Data::Raw(&[192, 0, 2, 1]);

#[test]
fn foreign_records_are_dropped() {
    let answer = message(
        "www.example.com",
        qtype::A,
        0x8180,
        &[
            (1, "bank.example", qtype::A, 300, IP),
            (1, "cdn.example.net", qtype::A, 200, IP),
            (1, "www.example.com", qtype::CNAME, 100, Data::Name("cdn.example.net")),
            (2, "example.com", qtype::NS, 5, Data::Name("ns.evil.example")),
            (3, "ns.evil.example", qtype::A, 5, IP),
        ],
    );
    let (rebuilt, out) = run("www.example.com", qtype::A, &answer).expect("sound");
    // In the order of the chain, whatever the order was before.
    let expected = [("www.example.com".to_owned(), qtype::CNAME, 100), ("cdn.example.net".to_owned(), qtype::A, 200)];
    assert_eq!(owners(&out), expected);
    assert_eq!((rebuilt.ttl, rebuilt.answered, rebuilt.last), (Some(100), true, name("cdn.example.net")));
}

#[test]
fn an_answer_to_another_question_is_refused() {
    let answer = message("www.example.com", qtype::A, 0x8180, &[]);
    assert_eq!(run("www.example.org", qtype::A, &answer).expect_err("name"), Error::Mismatch);
    assert_eq!(run("www.example.com", qtype::AAAA, &answer).expect_err("type"), Error::Mismatch);
    let query = message("www.example.com", qtype::A, 0x0100, &[]);
    assert_eq!(run("www.example.com", qtype::A, &query).expect_err("a query"), Error::Mismatch);
}

#[test]
fn a_chain_must_end() {
    let answer = message(
        "a.example",
        qtype::A,
        0x8180,
        &[
            (1, "a.example", qtype::CNAME, 9, Data::Name("b.example")),
            (1, "b.example", qtype::CNAME, 9, Data::Name("a.example")),
        ],
    );
    assert_eq!(run("a.example", qtype::A, &answer).expect_err("a loop"), Error::Mismatch);
}

#[test]
fn a_negative_answer_lives_as_long_as_the_soa_says() {
    let soa = |owner| (2, owner, qtype::SOA, 3600, Data::Soa("ns.example.com", 60));
    let missing = message("no.example.com", qtype::A, 0x8183, &[soa("example.com")]);
    let (rebuilt, out) = run("no.example.com", qtype::A, &missing).expect("sound");
    assert_eq!((rebuilt.ttl, rebuilt.rcode, rebuilt.answered), (Some(60), 3, false));
    assert_eq!(owners(&out).len(), 1);
    // A foreign zone cannot vouch for this name, and without a SOA nothing is stored.
    let foreign = message("no.example.com", qtype::A, 0x8183, &[soa("example.net")]);
    assert_eq!(run("no.example.com", qtype::A, &foreign).expect("sound").0.ttl, None);
}

#[test]
fn truncated_and_failed_answers_are_not_stored() {
    let records = || [(1, "a.example", qtype::A, 60, IP)];
    let ttl =
        |flags| run("a.example", qtype::A, &message("a.example", qtype::A, flags, &records())).expect("sound").0.ttl;
    assert_eq!(ttl(0x8180), Some(60));
    assert_eq!(ttl(0x8380), None, "truncated");
    assert_eq!(ttl(0x8182), None, "SERVFAIL");
}

#[test]
fn compressed_names_in_data_survive() {
    let answer = message(
        "example.com",
        qtype::MX,
        0x8180,
        &[(
            1,
            "example.com",
            qtype::MX,
            60,
            // Preference 10, "mail", pointer to the question.
            Data::Raw(b"\0\x0a\x04Mail\xc0\x0c"),
        )],
    );
    let (_, out) = run("example.com", qtype::MX, &answer).expect("sound");
    assert!(out.windows(5).any(|part| part == b"\x04Mail"), "the spelling is kept");
    let wrong = message("example.com", qtype::MX, 0x8180, &[(1, "example.com", qtype::MX, 60, Data::Raw(b"\0"))]);
    assert_eq!(run("example.com", qtype::MX, &wrong).expect_err("too short"), Error::Length);
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(5_000) })]

    /// The property that `patch` needs: ageing a rebuilt answer changes lifetimes and nothing else.
    #[test]
    fn ageing_never_changes_a_rebuilt_answer(
        damage in vec((any::<prop::sample::Index>(), any::<u8>()), 0..5), age in any::<u32>(),
    ) {
        let mut answer = message("www.example.com", qtype::A, 0x8180, &[
            (1, "www.example.com", qtype::CNAME, 100, Data::Name("cdn.example.net")),
            (1, "cdn.example.net", qtype::CNAME, 0x03616263, Data::Name("x.cdn.example.net")),
            (1, "x.cdn.example.net", qtype::A, 200, IP),
            (2, "example.net", qtype::SOA, 3600, Data::Soa("ns.example.net", 60)),
        ]);
        for (at, value) in damage {
            let at = at.index(answer.len());
            answer[at] = value;
        }
        if let Ok((_, out)) = run("www.example.com", qtype::A, &answer) {
            let end = Question::parse(&out).expect("a question").end;
            let mut aged = out.clone();
            let same = out[HEADER..end].to_vec();
            patch(&mut aged, 7, &same, age, u32::MAX).expect("sound");
            let expected: Vec<_> =
                owners(&out).into_iter().map(|(owner, rtype, ttl)| (owner, rtype, ttl.saturating_sub(age))).collect();
            prop_assert_eq!(owners(&aged), expected);
        }
    }
}
