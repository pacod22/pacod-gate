//! Any changes of any configuration, and any name from a device in a rule.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pacod_gate_config::{Change, Config, edit, settings};
use pacod_gate_wire::Name;

const TEXT: &str =
    "# a\n[[upstream]]\nurl = \"udp://192.0.2.53\"\n[[rule]]\nmatch = \"a.example\" # b\naction = \"block\"\n";

fuzz_target!(|input: &str| {
    let (changes, text) = input.split_once('\u{0}').unwrap_or((input, TEXT));
    if let Ok(changes) = serde_json::from_str::<Vec<Change>>(changes) {
        for text in [text, TEXT] {
            if let Ok(new) = edit(text, &changes) {
                settings(&new).expect("the result is correct");
            }
        }
    }
    // Nothing that a device asks for becomes a pattern, or anything but one more rule.
    let change = Change::Name { name: input.into(), action: "allow".into(), groups: None };
    if let Ok(new) = edit(TEXT, &[change]) {
        let config = Config::parse(&new).expect("correct");
        assert_eq!(config.rule.len(), 2);
        assert!(!config.rule[1].matches.starts_with(['/', '|', '*']));
        assert_eq!(Name::from_text(&config.rule[1].matches), Name::from_text(input));
        assert_eq!(config.rule[1].action, "allow");
        assert!(new.starts_with(TEXT));
    }
});
