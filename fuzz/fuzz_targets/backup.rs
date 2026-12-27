//! Any file as a backup: as something sealed, and as what is in it for somebody who knows the passphrase.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pacod_gate_control::fuzz_backup;

fuzz_target!(|content: &[u8]| fuzz_backup(content));
