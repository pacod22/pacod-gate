//! Files of other programs: no panic, no endless loop, and whatever comes out is a correct configuration.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pacod_gate_config::import::pihole::{self, Export};
use pacod_gate_config::import::{adguard, sqlite::Database, yaml};

const BASE: &str = "[[upstream]]\nurl = \"udp://192.0.2.1\"\n";

fuzz_target!(|data: &[u8]| {
    let Some((kind, data)) = data.split_first() else { return };
    let result = match kind % 4 {
        0 => {
            let Ok(database) = Database::open(data) else { return };
            for table in ["group", "adlist", "plain", "pairs"] {
                let _ = database.rows(table, ["id", "left", "text", "name"]);
            }
            pihole::import(Export { database: Some(data), ..Export::default() }, BASE, true)
        }
        1 => {
            let Ok(text) = str::from_utf8(data) else { return };
            pihole::import(Export { settings: Some(text), ..Export::default() }, BASE, true)
        }
        2 => {
            let Ok(text) = str::from_utf8(data) else { return };
            let _ = yaml::parse(text);
            return;
        }
        _ => {
            let Ok(text) = str::from_utf8(data) else { return };
            adguard::import(text, BASE, true)
        }
    };
    match result {
        Ok(imported) => drop(pacod_gate_config::settings(&imported.text).expect("correct")),
        // The file is refused, but never because of what this program has made from it.
        Err(problem) => assert!(problem.place.ends_with(".db") || problem.place.contains('.'), "{problem}"),
    }
});
