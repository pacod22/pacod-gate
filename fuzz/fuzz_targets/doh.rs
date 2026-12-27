//! The query in the address of a DNS over HTTPS request.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pacod_gate_dns::from_address;

const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The other direction, written in another way: bit by bit.
fn spell(message: &[u8]) -> String {
    let bits: Vec<u8> = message.iter().flat_map(|byte| (0..8).rev().map(move |bit| byte >> bit & 1)).collect();
    let letter = |part: &[u8]| {
        let value = (0..6).fold(0, |value, at| value << 1 | part.get(at).copied().unwrap_or(0));
        char::from(LETTERS[usize::from(value)])
    };
    bits.chunks(6).map(letter).collect()
}

fuzz_target!(|data: &[u8]| {
    let spelled = format!("dns={}", spell(data));
    assert_eq!(from_address(&spelled).as_deref(), (data.len() <= 4096).then_some(data));
    if let Ok(text) = std::str::from_utf8(data)
        && let Some(message) = from_address(text)
    {
        // Every message has only one spelling.
        assert!(text.split('&').any(|part| part == format!("dns={}", spell(&message))));
    }
});
