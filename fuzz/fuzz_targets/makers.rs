//! Any file with manufacturers of network devices.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pacod_gate_control::fuzz_makers;

fuzz_target!(|content: &[u8]| fuzz_makers(content));
