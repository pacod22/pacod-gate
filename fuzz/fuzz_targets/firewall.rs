//! Any text as rules for the firewall: the process that reads them has the rights of the administrator.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pacod_gate_config::{FirewallRules, Format};

fuzz_target!(|text: &str| {
    // Also as the inside of strings, which a fuzzer reaches only after a long time.
    let value = text.replace(['"', '\\'], "").replace(char::is_control, "");
    let inside = format!(
        r#"{{"interfaces":["{value}"],"except":["{value}"],"plain":"redirect","encrypted":true,"servers":["{value}"]}}"#
    );
    let interface = format!(
        r#"{{"interfaces":["{value}"],"except":["::1"],"plain":"redirect","encrypted":true,"servers":["192.0.2.1"]}}"#
    );
    for text in [text, &inside, &interface] {
        let Ok(rules) = serde_json::from_str::<FirewallRules>(text) else { continue };
        for format in [Format::Own, Format::Nftables, Format::Iptables, Format::Addresses] {
            let Ok(shown) = rules.text(format) else { continue };
            // Nothing that a shell or `nft` could take for something else.
            assert!(shown.bytes().all(|byte| byte.is_ascii_graphic() || matches!(byte, b' ' | b'\n' | b'\t')));
            assert!(!shown.contains(['`', '\\', '\'', '*', '&']) || format == Format::Iptables);
            assert_eq!(shown.matches("$(").count(), 0);
        }
    }
});
