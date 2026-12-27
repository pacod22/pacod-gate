//! Any answer goes through the check of its addresses.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pacod_gate_dns::{Guard, Objection};
use pacod_gate_wire::Name;

fuzz_target!(|data: &[u8]| {
    let name = Name::from_text("a.example").expect("a name");
    let open = Guard { rebinding: false, private_names: Vec::new(), networks: Vec::new() };
    assert_eq!(open.object(&name, data, true), None);
    let everything = vec!["0.0.0.0/0".parse().expect("a network"), "::/0".parse().expect("a network")];
    let closed = Guard { networks: everything, ..Guard::default() };
    // What is private stays so, whatever else is blocked.
    if Guard::default().object(&name, data, false).is_some() {
        assert_eq!(closed.object(&name, data, true), Some(Objection::Private));
    }
});
