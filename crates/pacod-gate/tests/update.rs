//! Lists are loaded from a real HTTPS server, and nothing that a provider does stops the filtering.
#![forbid(unsafe_code)]

mod common;

use common::{World, answer, list, text};
use pacod_gate_control::Updater;

#[test]
fn a_list_is_loaded_and_loaded_again_only_if_it_has_changed() {
    let world = World::new();
    world.page("/a.txt", answer("200 OK", "ETag: \"one\"\r\n", &list(0..100)));
    let output = world.apply(&[("a", &world.url("/a.txt"))], "");
    assert!(output.status.success(), "{}", text(&output));
    assert!(world.blocks("x.n7.example") && !world.blocks("n100.example"));

    world.page("/a.txt", answer("304 Not Modified", "", ""));
    let output = world.run(&["update"]);
    assert!(output.status.success() && text(&output).contains("list a: nothing new"), "{}", text(&output));
    assert!(world.requests.lock().expect("no panic")[1].to_lowercase().contains("if-none-match: \"one\""));
    assert_eq!(world.store().active().expect("readable"), Some(1), "no new version without a reason");

    world.page("/a.txt", answer("200 OK", "ETag: \"two\"\r\n", &list(10..110)));
    let output = world.run(&["update"]);
    assert!(text(&output).contains("version 2 is active: 100 names"), "{}", text(&output));
    assert!(world.blocks("n105.example") && !world.blocks("n5.example"));
}

/// Work package 3.2: the failure of a provider leaves the filtering unchanged.
#[test]
fn a_failing_provider_changes_nothing() {
    let world = World::new();
    world.page("/a.txt", answer("200 OK", "", &list(0..100)));
    world.page("/b.txt", answer("200 OK", "", &list(200..300)));
    let output = world.apply(&[("a", &world.url("/a.txt")), ("b", &world.url("/b.txt"))], "");
    assert!(output.status.success(), "{}", text(&output));
    let whole = answer("200 OK", "", &list(0..90));
    for (page, expected) in [
        (answer("500 Internal Server Error", "", ""), "status 500"),
        (answer("404 Not Found", "", ""), "status 404"),
        (whole[..whole.len() - 50].to_vec(), "not complete"),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n||a.b\r\n".to_vec(), "not complete"),
        (answer("200 OK", "", "<html><body>Please log in</body></html>"), "contains no names"),
        (answer("200 OK", "", ""), "contains no names"),
        (answer("200 OK", "Content-Encoding: gzip\r\n", "x"), "compressed"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 300000000\r\n\r\n".to_vec(), "larger than"),
        (answer("302 Found", "Location: http://lists.example/a.txt\r\n", ""), "only https://"),
        (answer("302 Found", "Location: /loop.txt\r\n", ""), "too often"),
        (b"nonsense\r\n\r\n".to_vec(), "failed"),
        (Vec::new(), "failed"),
    ] {
        world.page("/a.txt", page.clone());
        world.page("/loop.txt", page);
        let output = world.run(&["update"]);
        let shown = text(&output);
        assert_eq!(output.status.code(), Some(1), "{shown}");
        assert!(shown.contains(expected), "{shown}\nexpected: {expected}");
        assert_eq!(world.store().active().expect("readable"), Some(1));
        assert!(world.blocks("n5.example") && world.blocks("n205.example"));
    }
    // The other list is still updated.
    world.page("/b.txt", answer("200 OK", "", &list(210..310)));
    assert_eq!(world.run(&["update"]).status.code(), Some(1));
    assert!(world.blocks("n5.example") && world.blocks("n305.example"));
    let store = world.store();
    assert_eq!(Updater::new(&store, "unused").attempts().failures, 13);
}

#[test]
fn a_large_change_waits_for_confirmation() {
    let world = World::new();
    world.page("/a.txt", answer("200 OK", "", &list(0..100)));
    assert!(world.apply(&[("a", &world.url("/a.txt"))], "").status.success());
    world.page("/a.txt", answer("200 OK", "", &list(0..49)));
    let output = world.run(&["update"]);
    assert!(text(&output).contains("0 added, 51 removed, 100 before"), "{}", text(&output));
    assert!(world.blocks("n70.example"));
    assert!(text(&world.run(&["update", "--confirm"])).contains("version 2 is active"));
    assert!(!world.blocks("n70.example"));
}

#[test]
fn only_trusted_public_servers_are_asked() {
    let world = World::new();
    world.page("/public.txt", answer("200 OK", "", &list(0..10)));
    world.page("/a.txt", answer("307 Temporary Redirect", "Location: /b.txt#part\r\n", ""));
    world.page("/b.txt", answer("200 OK", "", &list(0..10)));
    let output = world.apply(&[("a", &world.url("/public.txt"))], "");
    assert!(text(&output).contains("private network"), "{}", text(&output));
    assert!(world.requests.lock().expect("no panic").is_empty(), "not even a connection");
    let other = world.url("/a.txt").replace("lists.example", "other.example");
    let output = world.apply(&[("a", &other)], "");
    assert!(text(&output).contains("certificate"), "a name that is not in the certificate: {}", text(&output));
    assert!(world.store().active().expect("readable").is_none());
    assert!(world.apply(&[("a", &world.url("/a.txt"))], "").status.success(), "a proper redirect");
}

#[test]
fn a_list_cannot_block_protected_names() {
    let world = World::new();
    let content = "||lists.example^\n||example^\n||deb.debian.org^\n||own.test^\n||ads.test^\n";
    world.page("/a.txt", answer("200 OK", "", content));
    let more = "protected = [\"||own.test^\"]";
    let output = world.apply(&[("a", &world.url("/a.txt"))], more);
    assert!(text(&output).contains("4 entries would block protected names"), "{}", text(&output));
    assert!(world.blocks("ads.test"));
    for name in ["lists.example", "deb.debian.org", "a.own.test"] {
        assert!(!world.blocks(name), "{name}");
    }
}
