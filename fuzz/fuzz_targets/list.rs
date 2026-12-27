//! Any bytes as a block list.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut found = 0;
    let report = pacod_gate_lists::parse(data, 1 << 16, |_| found += 1);
    assert_eq!(report.expect("inputs are shorter than the limit").entries, found);
});
