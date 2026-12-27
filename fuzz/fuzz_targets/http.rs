#![no_main]
//! What clients send to the URL gateway inside of TLS, and certificates of servers.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    pacod_gate_gateway::fuzz_http(bytes);
    pacod_gate_gateway::fuzz_certificate(bytes);
});
