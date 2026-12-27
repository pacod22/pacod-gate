//! A syslog server and the settings for it.

use std::io::Read;
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A syslog server for TCP. Returns its port and what it has received.
pub fn syslog(listener: TcpListener) -> (u16, Arc<Mutex<Vec<String>>>) {
    let port = listener.local_addr().expect("an address").port();
    let received: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = received.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut text = String::new();
            stream.read_to_string(&mut text).expect("text");
            let mut rest = &text[..];
            // Each message has its length before it.
            while let Some((length, more)) = rest.split_once(' ') {
                let (message, more) = more.split_at(length.parse().expect("a length"));
                seen.lock().expect("no panic").push(message.to_string());
                rest = more;
            }
        }
    });
    (port, received)
}

pub fn local() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").expect("a socket")
}

/// Waits for a message that contains this text.
pub fn wait_for(received: &Mutex<Vec<String>>, what: &str, longest: u64) -> String {
    let end = Instant::now() + Duration::from_secs(longest);
    loop {
        let found = received.lock().expect("no panic").iter().find(|message| message.contains(what)).cloned();
        if let Some(found) = found {
            return found;
        }
        assert!(Instant::now() < end, "{what:?} is missing in {:?}", received.lock().expect("no panic"));
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn receiver(name: &str, url: &str, more: &str) -> String {
    format!("[[receiver]]\nname = \"{name}\"\nurl = \"{url}\"\nprivate = true\n{more}\n")
}
