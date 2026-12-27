//! The command line of the program, as a user sees it.
#![forbid(unsafe_code)]

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pacod-gate")).args(args).output().expect("the program starts")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("UTF-8")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("UTF-8")
}

#[test]
fn version_names_program_and_version() {
    let output = run(&["--version"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), format!("pacod-gate {}\n", env!("CARGO_PKG_VERSION")));
}

#[test]
fn help_lists_every_role() {
    let output = run(&["--help"]);
    assert_eq!(output.status.code(), Some(0));
    for role in ["dns", "control", "dhcp", "gateway"] {
        assert!(stdout(&output).contains(&format!("\n  {role} ")), "{role} is missing");
    }
}

#[test]
fn a_role_without_a_configuration_fails_and_says_so() {
    for role in ["dns", "dhcp", "gateway"] {
        let output = run(&[role, "--state", "/nowhere/pacod-gate"]);
        assert_eq!(output.status.code(), Some(1), "{role}");
        assert!(stderr(&output).contains(&format!("{role}: there is no configuration yet")), "{}", stderr(&output));
        assert!(stdout(&output).is_empty());
    }
}

#[test]
fn wrong_usage_exits_with_2() {
    for args in [
        &[][..],
        &["dnss"],
        &["dns", "extra"],
        &["dns", "--state"],
        &["check"],
        &["apply", "a", "b"],
        &["rollback", "1"],
        &["app", "add", "x"],
        &["app", "add", "x", "--role", "king"],
        &["--version", "extra"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(stderr(&output).contains("Usage: pacod-gate"), "{args:?}");
    }
}

/// From the file to the running server, as an administrator does it.
#[test]
fn a_configuration_is_checked_applied_served_and_taken_back() {
    use std::io::{BufRead, BufReader};
    let place = std::env::temp_dir().join(format!("pacod-gate-cli-{}", std::process::id()));
    std::fs::create_dir(&place).expect("a new directory");
    let (state, file) = (place.join("state"), place.join("config.toml"));
    let (state, file) = (state.to_str().expect("UTF-8"), file.to_str().expect("UTF-8"));
    let write = |rule: &str| {
        let text = format!(
            "[server]\nlisten = [\"127.0.0.1:0\"]\n[[upstream]]\nurl = \"udp://192.0.2.53\"\n[[rule]]\nmatch = \"{rule}\"\naction = \"block\"\n"
        );
        std::fs::write(file, text).expect("written");
    };
    let no_state = run(&["dns", "--state", state]);
    assert_eq!(no_state.status.code(), Some(1));
    write("bad..example");
    for command in ["check", "apply"] {
        let output = run(&[command, file, "--state", state]);
        assert_eq!(output.status.code(), Some(1));
        assert!(stderr(&output).contains("rule 1: it is not a valid name"), "{}", stderr(&output));
    }
    write("bad.example");
    assert!(stdout(&run(&["check", file, "--state", state])).contains("the configuration is correct"));
    assert_eq!(stdout(&run(&["apply", file, "--state", state])), "version 1 is active: 1 names\n");

    let mut server = Command::new(env!("CARGO_BIN_EXE_pacod-gate"))
        .args(["dns", "--state", state])
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("the server starts");
    // Notices about missing protection can come first.
    let mut lines = BufReader::new(server.stderr.take().expect("a pipe")).lines().map_while(Result::ok);
    let line = lines.find(|line| line.contains("listening on")).expect("the server listens");
    let address = line.trim().rsplit(' ').next().expect("an address");
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket");
    socket.set_read_timeout(Some(std::time::Duration::from_secs(5))).expect("set");
    socket.send_to(b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x03bad\x07example\0\0\x01\0\x01", address).expect("sent");
    let mut reply = [0; 512];
    let received = socket.recv(&mut reply);
    server.kill().expect("stopped");
    server.wait().expect("ended");
    let length = received.expect("an answer");
    assert_eq!(&reply[length - 4..length], [0, 0, 0, 0], "blocked");

    write("other.example");
    assert_eq!(stdout(&run(&["apply", file, "--state", state])), "version 2 is active: 1 names\n");
    assert_eq!(stdout(&run(&["rollback", "--state", state])), "version 1 is active\n");
    std::fs::remove_dir_all(&place).expect("removed");
}
