//! Shows what a list file contains: `cargo run --release -p pacod-gate-lists --example report <file>`.
#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, BufReader};

use pacod_gate_lists::{Reason, parse};

fn main() -> io::Result<()> {
    for path in std::env::args().skip(1) {
        let start = std::time::Instant::now();
        let report = parse(BufReader::new(File::open(&path)?), 1 << 30, |_| ())?;
        println!("{path}: {} lines, {} names, {:?}", report.lines, report.entries, start.elapsed());
        for reason in Reason::ALL {
            let ignored = report.ignored(reason);
            if ignored.count > 0 {
                println!("  {reason:?}: {} ignored, such as {:?}", ignored.count, ignored.examples);
            }
        }
    }
    Ok(())
}
