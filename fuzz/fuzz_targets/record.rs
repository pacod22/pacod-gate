//! Any text as the data of an own record.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pacod_gate_policy::RecordData;

const TYPES: [&str; 9] = ["A", "AAAA", "CNAME", "PTR", "SRV", "MX", "TXT", "CAA", "NAPTR"];

fuzz_target!(|data: (u8, &str)| {
    let rtype = TYPES[usize::from(data.0) % TYPES.len()];
    if let Ok(record) = RecordData::parse(rtype, data.1) {
        // Escapes only make data shorter; each of the few fields adds at most two bytes.
        assert!(record.bytes().len() <= data.1.len() * 2 + 16);
    }
});
