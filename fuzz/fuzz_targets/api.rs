//! Any address as a call of the API, and any text as a message to the DNS process.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pacod_gate_control::{Call, Request};

fuzz_target!(|text: &str| {
    let _ = Request::parse(text.as_bytes());
    let paths = ["", "/v1/explain?", "/v1/pause?", "/v1/queries?", "/v1/lists/update?", "/v1/statistics?"];
    for method in ["GET", "POST", "PUT"] {
        for path in paths {
            if let Ok(call) = Call::parse(method, &format!("{path}{text}")) {
                let (method, address) = call.address();
                assert_eq!(Call::parse(method, &address), Ok(call));
            }
        }
    }
});
