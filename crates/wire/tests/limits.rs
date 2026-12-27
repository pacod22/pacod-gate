//! Cases with a known answer.
#![forbid(unsafe_code)]

use pacod_gate_wire::{Error, HEADER, Name, Query, patch};

fn query(flags: [u8; 2], counts: [u8; 4], rest: &[u8]) -> Vec<u8> {
    let mut message = vec![0x12, 0x34, flags[0], flags[1]];
    message.extend(counts.iter().flat_map(|&count| [0, count]));
    message.extend_from_slice(rest);
    message
}

const QUESTION: &[u8] = b"\x03WWW\x07example\x03com\0\0\x01\0\x01";
const OPT: &[u8] = b"\0\0\x29\x04\xd0\0\0\x80\0\0\x06\0\x0a\0\x02ab";

fn at_header(name: &[u8]) -> Result<Name, Error> {
    Name::parse(&[&[0; HEADER][..], name].concat(), HEADER).map(|(name, _)| name)
}

#[test]
fn a_query_with_options() {
    let message = query([1, 0], [1, 0, 0, 1], &[QUESTION, OPT].concat());
    let query = Query::parse(&message).expect("valid");
    assert_eq!(query.question.name.to_string(), "www.example.com");
    assert!(query.header.recursion_desired());
    let edns = query.edns.expect("EDNS");
    assert_eq!((edns.udp_size, edns.dnssec_ok, edns.version), (1232, true, 0));
    assert_eq!(edns.option(&message, 10), Some(&b"ab"[..]));
    assert_eq!(edns.option(&message, 8), None);
}

#[test]
fn what_is_not_a_query_is_refused() {
    let parse = |flags, counts, rest: &[u8]| Query::parse(&query(flags, counts, rest)).expect_err("refused");
    assert_eq!(parse([0x80, 0], [1, 0, 0, 0], QUESTION), Error::NotAQuery);
    assert_eq!(parse([0x28, 0], [1, 0, 0, 0], QUESTION), Error::Opcode);
    assert_eq!(parse([0, 0], [0, 0, 0, 0], b""), Error::Format);
    assert_eq!(parse([0, 0], [2, 0, 0, 0], &[QUESTION, QUESTION].concat()), Error::Format);
    assert_eq!(parse([0, 0], [1, 0, 0, 2], &[QUESTION, OPT, OPT].concat()), Error::Format);
    assert_eq!(parse([0, 0], [1, 0, 0, 1], QUESTION), Error::Length);
}

#[test]
fn a_name_has_at_most_255_bytes() {
    let labels = |last: usize| {
        let mut wire = [&[63][..], &[b'a'; 63]].concat().repeat(3);
        wire.push(last as u8);
        wire.extend(vec![b'a'; last]);
        wire.push(0);
        wire
    };
    assert_eq!(at_header(&labels(61)).expect("255 bytes").as_bytes().len(), 255);
    assert_eq!(at_header(&labels(62)), Err(Error::Name));
    let text = |last: usize| format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(last));
    assert_eq!(Name::from_text(&text(61)), at_header(&labels(61)));
    assert_eq!(Name::from_text(&text(62)), Err(Error::Name));
}

#[test]
fn a_pointer_must_lead_backwards() {
    assert_eq!(at_header(b"\xc0\x0c"), Err(Error::Name), "to itself");
    assert_eq!(at_header(b"\xc0\x0e\0"), Err(Error::Name), "forwards");
    assert_eq!(at_header(b"\xc0\x00"), Err(Error::Name), "into the header");
    assert_eq!(at_header(b"\x01a\xc0\x0c"), Err(Error::Name), "to its own part");
    assert_eq!(at_header(b"\x41a\0"), Err(Error::Name), "unknown label type");
}

#[test]
fn wrong_text_is_refused() {
    for text in ["", "..", "a..b", ".a", "a\\", "a\\25", "a\\999", &"a".repeat(64)] {
        assert_eq!(Name::from_text(text), Err(Error::Name), "{text:?}");
    }
    assert_eq!(Name::from_text("."), Ok(Name::ROOT));
    assert_eq!(Name::from_text("A.b."), Name::from_text("a.B"));
}

#[test]
fn parents_and_domains() {
    let name = Name::from_text("a.bc.de").expect("valid");
    let suffixes: Vec<&[u8]> = name.suffixes().collect();
    assert_eq!(suffixes, [&b"\x01a\x02bc\x02de\0"[..], b"\x02bc\x02de\0", b"\x02de\0", b"\0"]);
    assert!(name.is_within(&Name::from_text("bc.de").expect("valid")));
    assert!(!name.is_within(&Name::from_text("c.de").expect("valid")));
}

#[test]
fn an_answer_to_another_question_is_not_patched() {
    let mut answer = query([0x81, 0x80], [1, 0, 0, 0], QUESTION);
    let mut other = QUESTION.to_vec();
    other[1] = b'x';
    assert_eq!(patch(&mut answer, 1, &other, 0, 60), Err(Error::Format));
}

/// 65 is `A` and 97 is `a`: only the name may differ in letter case, not the type.
#[test]
fn an_answer_for_another_type_is_not_patched() {
    let question = |qtype: u8| [&QUESTION[..QUESTION.len() - 3], &[qtype, 0, 1]].concat();
    let mut answer = query([0x81, 0x80], [1, 0, 0, 0], &question(65));
    assert_eq!(patch(&mut answer, 1, &question(97), 0, 60), Err(Error::Format));
    assert_eq!(patch(&mut answer, 1, &question(65), 0, 60), Ok(()));
}

/// Found by fuzzing: the label at the pointer's target covered the record that holds the pointer.
#[test]
fn a_name_must_not_run_past_the_place_that_points_to_it() {
    let message = [&[0; HEADER][..], b"\x03\xc0\x0c\x01\0\0"].concat();
    assert_eq!(Name::parse(&message, HEADER + 1), Err(Error::Name));
    let sound = [&[0; HEADER][..], b"\x01a\0\x01b\xc0\x0c"].concat();
    let (name, after) = Name::parse(&sound, HEADER + 3).expect("valid");
    assert_eq!((name.to_string().as_str(), after), ("b.a", sound.len()));
}
