//! The parser against the `domain` crate, with random messages.
#![forbid(unsafe_code)]

use domain::base::iana::{Class, Rtype};
use domain::base::name::ToName;
use domain::base::rdata::UnknownRecordData;
use domain::base::{Message, MessageBuilder, Name as DomainName, StaticCompressor, Ttl};
use pacod_gate_wire::{Error, HEADER, Header, Name, Query, Question, Records, patch, qtype};
use proptest::collection::vec;
use proptest::prelude::*;

type TheirName = DomainName<Vec<u8>>;

#[derive(Clone, Debug)]
struct Sample {
    id: u16,
    names: Vec<TheirName>,
    qtype: u16,
    records: Vec<(usize, u16, u32, Vec<u8>)>,
    edns: Option<(u16, bool)>,
}

fn name() -> impl Strategy<Value = TheirName> {
    vec(vec(any::<u8>(), 1..=20), 0..=6).prop_map(|labels| {
        let mut wire = Vec::new();
        for label in labels {
            wire.push(label.len() as u8);
            wire.extend(label);
        }
        wire.push(0);
        DomainName::from_octets(wire).expect("a valid name")
    })
}

fn sample() -> impl Strategy<Value = Sample> {
    let rtype = any::<u16>().prop_filter("EDNS is added separately", |rtype| *rtype != qtype::OPT);
    let record = (any::<usize>(), rtype.clone(), 0..=0x7fff_ffffu32, vec(any::<u8>(), 0..40));
    (any::<u16>(), vec(name(), 1..5), rtype, vec(record, 0..12), proptest::option::of(any::<(u16, bool)>()))
        .prop_map(|(id, names, qtype, records, edns)| Sample { id, names, qtype, records, edns })
}

/// Written by `domain`, with compressed names.
fn build(sample: &Sample, response: bool) -> Vec<u8> {
    let target = StaticCompressor::new(Vec::new());
    let mut builder = MessageBuilder::from_target(target).expect("a builder");
    builder.header_mut().set_id(sample.id);
    builder.header_mut().set_qr(response);
    let mut builder = builder.question();
    builder.push((&sample.names[0], Rtype::from_int(sample.qtype), Class::IN)).expect("room");
    let mut builder = builder.answer();
    for (owner, rtype, ttl, data) in sample.records.iter().filter(|_| response) {
        let data = UnknownRecordData::from_octets(Rtype::from_int(*rtype), data.as_slice()).expect("short data");
        let owner = &sample.names[owner % sample.names.len()];
        builder.push((owner, Class::IN, Ttl::from_secs(*ttl), data)).expect("room");
    }
    let mut builder = builder.additional();
    if let Some((size, dnssec_ok)) = sample.edns {
        builder
            .opt(|opt| {
                opt.set_udp_payload_size(size);
                opt.set_dnssec_ok(dnssec_ok);
                Ok(())
            })
            .expect("room");
    }
    builder.finish().into_target()
}

fn lower(name: &impl ToName) -> Vec<u8> {
    name.to_vec().as_slice().to_ascii_lowercase()
}

/// Owner, type, class, lifetime and data length of a record.
type Fields = (Vec<u8>, u16, u16, u32, usize);

/// Every record, as `domain` reads it.
fn theirs(bytes: &[u8]) -> Option<Vec<Fields>> {
    let message = Message::from_octets(bytes).ok()?;
    let mut found = Vec::new();
    let mut section = message.answer().ok()?;
    loop {
        for record in &mut section {
            let record = record.ok()?;
            found.push((
                lower(&record.owner()),
                record.rtype().to_int(),
                record.class().to_int(),
                record.ttl().as_secs(),
                record.rdlen().into(),
            ));
        }
        match section.next_section().ok()? {
            Some(next) => section = next,
            None => return Some(found),
        }
    }
}

fn ours(bytes: &[u8]) -> Result<Vec<Fields>, Error> {
    let (header, question) = (Header::parse(bytes)?, Question::parse(bytes)?);
    Records::after_question(bytes, &header, &question)
        .map(|record| record.map(|r| (r.owner.as_bytes().to_vec(), r.rtype, r.class, r.ttl, r.data.len())))
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(2_000) })]

    #[test]
    fn queries_are_read_alike(sample in sample()) {
        let bytes = build(&sample, false);
        let query = Query::parse(&bytes).expect("a valid query");
        prop_assert_eq!(query.header.id, sample.id);
        prop_assert_eq!(query.question.name.as_bytes(), lower(&sample.names[0]));
        prop_assert_eq!((query.question.qtype, query.question.qclass), (sample.qtype, 1));
        prop_assert_eq!(query.edns.map(|edns| (edns.udp_size, edns.dnssec_ok)), sample.edns);
    }

    #[test]
    fn answers_are_read_alike(sample in sample()) {
        let bytes = build(&sample, true);
        prop_assert_eq!(ours(&bytes).ok(), theirs(&bytes));
        prop_assert_eq!(Query::parse(&bytes), Err(Error::NotAQuery));
    }

    /// What this parser accepts, `domain` accepts too and reads alike. This parser may be stricter.
    #[test]
    fn damaged_answers_are_not_read_differently(
        sample in sample(),
        damage in vec((any::<prop::sample::Index>(), any::<u8>()), 1..6),
        cut in any::<prop::sample::Index>(),
        shorten in any::<bool>(),
    ) {
        let mut bytes = build(&sample, true);
        for (at, value) in damage {
            let at = at.index(bytes.len());
            bytes[at] = value;
        }
        if shorten {
            bytes.truncate(cut.index(bytes.len()));
        }
        // More than one question is refused elsewhere.
        if bytes.get(4..6) == Some(&[0, 1]) && let Ok(found) = ours(&bytes) {
            prop_assert_eq!(Some(found), theirs(&bytes));
        }
        let _ = Query::parse(&bytes);
    }

    #[test]
    fn random_bytes_never_panic(mut bytes in vec(any::<u8>(), 0..600), question in vec(any::<u8>(), 0..40)) {
        let _ = Query::parse(&bytes);
        let _ = ours(&bytes);
        let _ = patch(&mut bytes, 1, &question, 1, 1);
    }

    #[test]
    fn a_patched_answer_differs_only_in_id_spelling_and_lifetime(
        sample in sample(), id in any::<u16>(), age in 0..100_000u32, limit in 0..100_000u32,
    ) {
        let bytes = build(&sample, true);
        let end = Question::parse(&bytes).expect("a question").end;
        let mut question = bytes[HEADER..end].to_vec();
        let letters = question.len() - 4;
        question[..letters].make_ascii_uppercase();
        let mut patched = bytes.clone();
        patch(&mut patched, id, &question, age, limit).expect("the same question");

        prop_assert_eq!(Header::parse(&patched).expect("a header").id, id);
        prop_assert_eq!(&patched[2..HEADER], &bytes[2..HEADER]);
        prop_assert_eq!(&patched[HEADER..end], question.as_slice());
        let mut expected = theirs(&bytes).expect("valid");
        for record in expected.iter_mut().filter(|record| record.1 != qtype::OPT) {
            record.3 = record.3.saturating_sub(age).min(limit);
        }
        prop_assert_eq!(theirs(&patched), Some(expected));
    }

    #[test]
    fn text_form_can_be_read_back(name in name()) {
        let (parsed, _) = Name::parse(&[&[0; HEADER][..], name.as_slice()].concat(), HEADER).expect("valid");
        let text = parsed.to_string();
        prop_assert!(text.bytes().all(|byte| byte.is_ascii_graphic()));
        prop_assert_eq!(Name::from_text(&text), Ok(parsed));
    }
}
