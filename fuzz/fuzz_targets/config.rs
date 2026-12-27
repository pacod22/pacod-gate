//! Any text as a configuration file.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pacod_gate_config::Config;

fuzz_target!(|text: &str| {
    // Also as the inside of strings, which a fuzzer reaches only after a long time.
    let value = text.replace(['\'', '\n', '\r'], "");
    let inside = format!(
        "[[upstream]]\nurl='udp://192.0.2.1'\n[[rule]]\nmatch='{value}'\naction='block'\n[[group]]\nname='g'\nclients=['{value}']\n[[receiver]]\nname='r'\nurl='{value}'\n"
    );
    for text in [text, &inside] {
        if let Ok(config) = Config::parse(text) {
            config.warnings();
        }
    }
});
