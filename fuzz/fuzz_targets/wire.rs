//! Any bytes as a DNS message: query, records, options and patching.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pacod_gate_wire::{HEADER, Header, Name, Query, Question, Records, patch};

fuzz_target!(|data: &[u8]| {
    if let Ok(query) = Query::parse(data) {
        if let Some(edns) = &query.edns {
            let _ = edns.option(data, 10);
        }
    }
    let (Ok(header), Ok(question)) = (Header::parse(data), Question::parse(data)) else { return };
    assert_eq!(Name::from_text(&question.name.to_string()), Ok(question.name));
    let _ = Records::after_question(data, &header, &question).filter(|record| record.is_ok()).count();
    let mut patched = data.to_vec();
    if patch(&mut patched, 7, &data[HEADER..question.end], 5, 60).is_ok() {
        assert_eq!(patched.len(), data.len());
        assert_eq!(Question::parse(&patched), Ok(question));
        // That the records stay the same holds only for answers built by this program: tests/compare.rs.
    }
});
