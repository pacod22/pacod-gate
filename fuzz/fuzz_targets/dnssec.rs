//! Any answer goes through the check of signatures. There is nobody to ask for keys.
#![no_main]

use std::sync::{Arc, LazyLock};

use libfuzzer_sys::fuzz_target;
use pacod_gate_resolver::dnssec::{Validator, Verdict};
use pacod_gate_resolver::upstream::Upstream;
use pacod_gate_wire::{Question, rebuild};

static VALIDATOR: LazyLock<Validator> = LazyLock::new(|| {
    let nobody = Upstream::new(&[], None).expect("possible");
    Validator::new(&[], Arc::new(nobody)).expect("the keys of the root zone")
});

fuzz_target!(|data: &[u8]| {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
    // As it is, and cleaned as in the program.
    let mut out = vec![0; 65_535];
    let cleaned = Question::parse(data).and_then(|question| rebuild(data, &question, true, &mut out));
    let cleaned = cleaned.map(|info| &out[..info.length]).unwrap_or_default();
    for message in [data, cleaned] {
        if let Some((verdict, _)) = runtime.block_on(VALIDATOR.check(message)) {
            assert_ne!(verdict, Verdict::Secure, "without a single key");
        }
    }
});
