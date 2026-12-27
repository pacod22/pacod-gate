//! Work package 6.7: the overview of devices. That several addresses of one device appear once is tested
//! with real MAC addresses in `packaging/tests/devices.sh`.
#![forbid(unsafe_code)]

mod common;

use std::time::{Duration, Instant};

use common::role::{CONTROL, Role, SERVER, ask, dns};
use common::{World, text};

fn wait(world: &World, what: &str) -> String {
    let start = Instant::now();
    loop {
        let shown = text(&world.run(&["devices"]));
        if shown.contains(what) {
            return shown;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "{what} is missing: {shown}");
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[test]
fn devices_are_shown_stay_and_go() {
    let world = World::new();
    let named = "[[record]]\nname = \"here.example\"\ntype = \"A\"\ndata = \"127.0.0.1\"\n";
    let apply = |more: &str| assert!(world.apply(&[], &[SERVER, named, more].concat()).status.success());
    apply("");
    let (_dns, address) = dns(&world);
    let mut control = Role::start(&world, CONTROL);
    control.wait_for("started");
    wait(&world, "no device has asked yet");
    // The watcher begins with the next query after its first look.
    let start = Instant::now();
    while !text(&world.run(&["devices"])).contains("127.0.0.1") {
        ask(&address, "a.example");
        assert!(start.elapsed() < Duration::from_secs(40), "{}", text(&world.run(&["devices"])));
        std::thread::sleep(Duration::from_millis(500));
    }
    let shown = wait(&world, "127.0.0.1");
    assert!(shown.contains("MAC address not known, here.example\n  first 2"), "{shown}");
    let file = world.place.join("state/control/devices.json");
    let start = Instant::now();
    while !file.exists() {
        assert!(start.elapsed() < Duration::from_secs(40), "not written down");
        std::thread::sleep(Duration::from_millis(200));
    }
    // From the file, while nothing runs.
    control.stop();
    wait(&world, "127.0.0.1");
    // Whoever hides clients in the log does not want them here, not even for a moment.
    apply("[log]\nlevel = \"no-clients\"\n");
    assert!(text(&world.run(&["devices"])).contains("there is no overview"));
    let control = Role::start(&world, CONTROL);
    control.wait_for("started");
    let start = Instant::now();
    while file.exists() {
        assert!(start.elapsed() < Duration::from_secs(20), "the file is still there");
        std::thread::sleep(Duration::from_millis(200));
    }
}
