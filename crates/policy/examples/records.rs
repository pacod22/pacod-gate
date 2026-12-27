//! Makes a policy file from lines of "name type data", to compare own records with another server.
#![forbid(unsafe_code)]

use pacod_gate_policy::{Action, BlockAnswer, Compiler, Group, RecordData, Zone};
use pacod_gate_wire::Name;

fn main() {
    let path = std::env::args().nth(1).expect("the file to write");
    let group = Group { allow: 0, block: 0, default: Action::Allow, answer: BlockAnswer::Null };
    let mut compiler = Compiler::new(group);
    let name = |text: &str| Name::from_text(text).expect("a name");
    compiler.add_zone(Zone {
        name: name("home.arpa"),
        reverse: vec![("192.168.1.0".parse().expect("valid"), 24), ("fd00::".parse().expect("valid"), 64)],
        groups: [1, 0, 0, 0],
        public: false,
        forward: None,
    });
    for line in std::io::stdin().lines() {
        let line = line.expect("text");
        let mut fields = line.splitn(3, ' ');
        let mut next = || fields.next().expect("three fields");
        let (owner, rtype, data) = (name(next()), next(), next());
        compiler.add_record(&owner, RecordData::parse(rtype, data).expect("valid data"), 300);
    }
    compiler.write(path.as_ref()).expect("written");
}
