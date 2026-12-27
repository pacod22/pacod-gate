//! Any bytes as a query log. The checksum is not compared in this build.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|content: &[u8]| {
    let mut file = b"PACODLOG\x01\0\0\0\0\0\0\0".to_vec();
    file.extend((content.len() as u32).to_le_bytes());
    file.extend([0; 4]);
    file.extend(content);
    let mut count = 0;
    let _ = pacod_gate_qlog::read_file(std::io::Cursor::new(file), 0, |record| {
        // Reaches a terminal or a page.
        let shown = record.name.map(|name| name.to_string()).unwrap_or_default();
        assert!(shown.bytes().all(|byte| (b'!'..=b'~').contains(&byte)));
        count += 1;
        true
    });
    assert!(count <= content.len());
});
