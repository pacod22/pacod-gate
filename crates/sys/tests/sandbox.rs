//! A thread gives up its rights and then tries what an intruder would.
#![cfg(target_os = "linux")]

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use pacod_gate_sys::sandbox::{Calls, Rights, enter};

struct Place(PathBuf);

impl Place {
    fn new() -> Place {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("pacod-gate-sandbox-{}-{number}", std::process::id()));
        for directory in ["versions", "log", "secrets", "control"] {
            fs::create_dir_all(path.join(directory)).expect("created");
        }
        fs::write(path.join("versions/policy"), "policy").expect("written");
        fs::write(path.join("secrets/key"), "key").expect("written");
        Place(path)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs `test` in a thread with these rights only. If the system lacks a protection, the test proves
/// nothing: that is an error in CI, and is said loudly elsewhere.
fn with(rights: Rights, test: impl FnOnce() + Send) {
    std::thread::scope(|scope| {
        let thread = scope.spawn(move || {
            let missing = enter(&rights).expect("possible");
            if missing.is_empty() {
                test();
            } else {
                assert!(std::env::var_os("CI").is_none(), "nothing was tested: this system lacks {missing:?}");
                eprintln!("NOT TESTED: this system lacks {missing:?}");
            }
        });
        thread.join().expect("the test passes");
    });
}

fn refused<T>(result: std::io::Result<T>) -> bool {
    result.is_err_and(|error| error.kind() == ErrorKind::PermissionDenied)
}

/// Work package 3.5.
#[test]
fn dns_reads_no_key_and_writes_no_configuration() {
    let place = Place::new();
    let (versions, log) = (place.0.join("versions"), place.0.join("log"));
    let api = place.0.join("control/socket");
    let _listener = UnixListener::bind(&api).expect("a socket");
    let rights = Rights { read: &[&versions], write: &[&log], execute: &[], calls: Calls::Dns };
    with(rights, || {
        let policy = versions.join("policy");
        assert_eq!(fs::read(&policy).expect("allowed"), b"policy");
        assert!(refused(fs::read(place.0.join("secrets/key"))), "the key of the certificate authority");
        assert!(refused(fs::read("/etc/passwd")));
        assert!(refused(fs::read_dir(&place.0)));
        assert!(refused(OpenOptions::new().write(true).open(&policy)));
        assert!(refused(File::create(versions.join("new"))));
        assert!(refused(File::create(place.0.join("current"))));
        assert!(refused(fs::remove_file(&policy)));
        assert!(fs::rename(&policy, log.join("policy")).is_err());
        // The way over the API of `control`.
        assert!(refused(UnixStream::connect(&api)));
        assert!(refused(Command::new("/proc/self/exe").spawn()));

        // What it needs still works, also in new threads.
        let file = log.join("1.log");
        std::thread::spawn(move || {
            File::create_new(&file).and_then(|mut file| file.write_all(b"x")).expect("allowed");
            fs::remove_file(&file).expect("allowed");
            assert!(refused(fs::read("/etc/passwd")), "in another thread");
        })
        .join()
        .expect("no error");
        UdpSocket::bind("127.0.0.1:0").expect("allowed");
        let listener = TcpListener::bind("127.0.0.1:0").expect("allowed");
        TcpStream::connect(listener.local_addr().expect("an address")).expect("allowed");
        let neighbours = pacod_gate_sys::neighbour::Neighbours::open().expect("allowed");
        assert!(neighbours.name(1).expect("allowed").starts_with(b"lo\0"), "groups by interface need it");
    });
}

/// Work package 7.1. The DHCP process belongs to the group that may use the socket of the DNS process,
/// and must not reach it all the same.
#[test]
fn dhcp_opens_no_socket_and_reaches_no_other_process() {
    let place = Place::new();
    let (versions, own) = (place.0.join("versions"), place.0.join("log"));
    let dns = place.0.join("control/socket");
    let _listener = UnixListener::bind(&dns).expect("a socket");
    let mine = UnixListener::bind(own.join("socket")).expect("a socket");
    let interfaces = pacod_gate_sys::packet::Interfaces::open().expect("a socket");
    let rights = Rights { read: &[&versions], write: &[&own], execute: &[], calls: Calls::Dhcp };
    std::thread::scope(|scope| {
        let (ready, go) = std::sync::mpsc::channel();
        let path = own.join("socket");
        // Another process that asks for the state. It ends also if the system lacks a protection.
        scope.spawn(move || go.recv().map(|()| UnixStream::connect(path).expect("allowed")));
        let (place, versions, own, dns) = (&place, &versions, &own, &dns);
        with(rights, move || {
            assert!(refused(UnixStream::connect(dns)), "pausing and older versions");
            assert!(refused(UdpSocket::bind("127.0.0.1:0")));
            assert!(refused(TcpStream::connect("127.0.0.1:1")));
            assert!(refused(pacod_gate_sys::packet::Sender::open()));
            assert!(refused(fs::read(place.0.join("secrets/key"))));
            assert!(refused(File::create(versions.join("new"))));
            assert!(refused(Command::new("/proc/self/exe").spawn()));
            // What it needs still works.
            fs::read(versions.join("policy")).expect("allowed");
            File::create_new(own.join("leases")).and_then(|file| file.sync_data()).expect("allowed");
            ready.send(()).expect("somebody waits");
            mine.accept().expect("allowed");
            assert!(interfaces.find("lo").expect_err("no Ethernet").to_string().contains("not an Ethernet"));
        });
    });
}

/// Work package 8.3. The gateway talks to the whole network, so it reaches nothing on this machine except
/// what was opened before.
#[test]
fn the_gateway_changes_only_its_log_and_reaches_no_other_process() {
    let place = Place::new();
    let (versions, own) = (place.0.join("versions"), place.0.join("log"));
    let dns = place.0.join("control/socket");
    let listener = UnixListener::bind(&dns).expect("a socket");
    let mut open = UnixStream::connect(&dns).expect("before");
    fs::write(own.join("authority"), "key").expect("written");
    let log = own.join("log");
    fs::create_dir(&log).expect("created");
    let rights = Rights { read: &[&versions, &own], write: &[&log], execute: &[], calls: Calls::Gateway };
    with(rights, || {
        assert!(refused(UnixStream::connect(&dns)), "pausing and older versions");
        assert!(refused(pacod_gate_sys::neighbour::Neighbours::open()));
        assert!(refused(fs::read(place.0.join("secrets/key"))));
        for directory in [&versions, &own] {
            assert!(refused(File::create(directory.join("new"))));
        }
        assert!(refused(OpenOptions::new().write(true).open(own.join("authority"))));
        assert!(refused(fs::remove_file(own.join("authority"))));
        assert!(refused(Command::new("/proc/self/exe").spawn()));
        // What it needs still works.
        fs::read(versions.join("policy")).expect("allowed");
        fs::read(own.join("authority")).expect("allowed");
        File::create_new(log.join("day")).and_then(|mut file| file.write_all(b"x")).expect("allowed");
        fs::remove_file(log.join("day")).expect("allowed");
        open.write_all(b"x").expect("allowed");
        let listener = TcpListener::bind("127.0.0.1:0").expect("allowed");
        TcpStream::connect(listener.local_addr().expect("an address")).expect("allowed");
        listener.accept().expect("allowed");
    });
    drop(listener);
}

#[test]
fn the_parser_has_neither_files_nor_network() {
    let place = Place::new();
    let mut open = File::create(place.0.join("log/output")).expect("created");
    with(Rights { read: &[], write: &[], execute: &[], calls: Calls::Parse }, || {
        assert!(refused(fs::read("/etc/passwd")));
        assert!(refused(File::create(place.0.join("log/other"))));
        assert!(refused(UdpSocket::bind("127.0.0.1:0")));
        assert!(refused(TcpStream::connect("127.0.0.1:1")));
        assert!(refused(Command::new("/proc/self/exe").spawn()));
        open.write_all(b"what is open stays open").expect("allowed");
    });
}

#[test]
fn the_loader_reads_only_certificates() {
    let place = Place::new();
    let certificates = place.0.join("versions");
    with(Rights { read: &[&certificates], write: &[], execute: &[], calls: Calls::Fetch }, || {
        fs::read(certificates.join("policy")).expect("allowed");
        assert!(refused(fs::read(place.0.join("secrets/key"))));
        assert!(refused(File::create(place.0.join("log/other"))));
        assert!(refused(TcpListener::bind("127.0.0.1:0")));
        assert!(refused(UnixStream::connect(place.0.join("control/socket"))));
        assert!(refused(Command::new("/proc/self/exe").spawn()));
        UdpSocket::bind("127.0.0.1:0").expect("allowed");
    });
}

#[test]
fn control_starts_only_its_own_program() {
    let place = Place::new();
    let program = place.0.join("program");
    // Another name for a program that ends at once.
    fs::copy("/bin/true", &program).expect("copied");
    let libraries = [Path::new("/lib"), Path::new("/usr/lib"), Path::new("/lib64")];
    let execute: Vec<&Path> = libraries.into_iter().chain([program.as_path()]).collect();
    let versions = place.0.join("versions");
    let rights = Rights { read: &[Path::new("/")], write: &[&versions], execute: &execute, calls: Calls::Control };
    with(rights, || {
        assert!(Command::new(&program).status().expect("allowed").success());
        assert!(pacod_gate_sys::disk::space(&versions).expect("allowed").0 > 0, "for the status");
        assert!(refused(Command::new("/bin/sh").spawn()));
        fs::rename(versions.join("policy"), versions.join("other")).expect("allowed");
        fs::create_dir(versions.join("new")).expect("allowed");
        fs::rename(versions.join("other"), versions.join("new/policy")).expect("allowed, from kernel 5.19 on");
        fs::hard_link(versions.join("new/policy"), versions.join("again")).expect("allowed, from kernel 5.19 on");
        assert!(refused(fs::hard_link(versions.join("again"), place.0.join("secrets/again"))));
        assert!(refused(File::create(place.0.join("secrets/new"))));
    });
}

/// Code that an intruder has written into memory cannot run.
#[test]
fn memory_never_becomes_a_program() {
    with(Rights { read: &[], write: &[], execute: &[], calls: Calls::Dns }, || {
        let map = |protection| {
            // SAFETY: A new anonymous mapping, which nothing uses and which stays until the end.
            unsafe {
                libc::mmap(std::ptr::null_mut(), 4096, protection, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
            }
        };
        assert_eq!(map(libc::PROT_READ | libc::PROT_EXEC), libc::MAP_FAILED);
        let memory = map(libc::PROT_READ | libc::PROT_WRITE);
        assert_ne!(memory, libc::MAP_FAILED);
        // SAFETY: Changes only the page that was mapped above.
        assert_eq!(unsafe { libc::mprotect(memory, 4096, libc::PROT_READ | libc::PROT_EXEC) }, -1);
    });
}
