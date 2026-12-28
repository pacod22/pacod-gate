//! Any address as a call of the API, any headers and content of somebody without login, any answer of a provider, and any text as a message to the DNS process.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pacod_gate_control::{Call, Request, fuzz_provider, fuzz_web};

fuzz_target!(|text: &str| {
    let _ = Request::parse(text.as_bytes());
    fuzz_provider(text);
    let mut parts = text.splitn(4, '\n');
    let mut part = || parts.next().unwrap_or_default();
    let (host, origin) = (part(), part());
    if fuzz_web(host, origin, part(), part()) {
        let host = host.to_ascii_lowercase();
        assert!(["gate.test", "gate.test:443", "192.0.2.1", "192.0.2.1:443"].contains(&&*host));
        assert_eq!(origin.to_ascii_lowercase(), format!("https://{host}"));
    }
    let paths = [
        "",
        "/v1/explain?",
        "/v1/pause?",
        "/v1/queries?",
        "/v1/lists/update?",
        "/v1/statistics?",
        "/v1/users/code?",
        "/v1/users?",
        "/v1/apps?",
        "/v1/devices?",
        "/v1/backup?",
        "/v1/restore?",
        "/v1/debug-report?",
        "/v1/audit?",
        "/v1/firewall/note?",
    ];
    for method in ["GET", "POST", "PUT", "DELETE"] {
        for path in paths {
            if let Ok(call) = Call::parse(method, &format!("{path}{text}")) {
                let (method, address) = call.address();
                // Written out, special characters take three times the room. Only then it can be too long.
                match Call::parse(method, &address) {
                    Err(failure) if address.len() > 4096 => assert_eq!(failure.status, 414),
                    again => assert_eq!(again, Ok(call)),
                }
            }
        }
    }
});
