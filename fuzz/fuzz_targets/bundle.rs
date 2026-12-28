//! Any answer of a leader, also as if its signature were good.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pacod_gate_control::fuzz_bundle;

fuzz_target!(|content: &[u8]| fuzz_bundle(content));
