//! Messages through real sockets on the loopback interface.

use std::net::{SocketAddr, UdpSocket};
use std::thread::sleep;
use std::time::Duration;

use pacod_gate_sys::socket::{BATCH, Batch, RECEIVE, SEND, bind, listen};

fn receive(batch: &mut Batch<RECEIVE>, socket: &UdpSocket) {
    for _ in 0..500 {
        match batch.receive(socket) {
            Ok(()) => return,
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock),
        }
        sleep(Duration::from_millis(2));
    }
    panic!("nothing arrived");
}

fn echo(listen: &str, local: &str) {
    let server = bind(format!("{listen}:0").parse().expect("an address")).expect("a socket");
    let port = server.local_addr().expect("an address").port();
    let to: SocketAddr = format!("{local}:{port}").parse().expect("an address");
    let client = UdpSocket::bind(format!("{local}:0")).expect("a client");
    client.set_read_timeout(Some(Duration::from_secs(2))).expect("a timeout");
    // Accepts only replies from the address that was asked.
    client.connect(to).expect("connected");

    let total = BATCH + 8;
    for number in 0..total {
        client.send(&[number as u8; 20]).expect("sent");
    }
    let (mut requests, mut replies) = (Batch::<RECEIVE>::default(), Batch::<SEND>::default());
    let mut seen = 0;
    while seen < total {
        receive(&mut requests, &server);
        for (message, peer) in requests.messages() {
            assert_eq!(message, [seen as u8; 20]);
            assert_eq!(peer.remote, client.local_addr().expect("an address"));
            assert_eq!(peer.local, Some(to.ip()));
            assert!(peer.interface > 0);
            seen += 1;
            assert!(replies.push(peer, |buffer| {
                buffer[..20].copy_from_slice(message);
                Some(20)
            }));
        }
        let count = replies.len();
        assert_eq!(replies.send(&server), count);
        assert!(replies.is_empty());
    }
    let mut buffer = [0; 100];
    for number in 0..total {
        assert_eq!(client.recv(&mut buffer).expect("a reply"), 20);
        assert_eq!(buffer[0], number as u8);
    }
}

#[test]
fn echo_over_ipv4() {
    echo("0.0.0.0", "127.0.0.1");
}

#[test]
fn echo_over_ipv6() {
    echo("[::]", "[::1]");
}

/// The reply must come from the address that was asked, not from the first one of the interface.
#[test]
#[cfg(target_os = "linux")]
fn echo_on_a_second_address() {
    echo("0.0.0.0", "127.0.0.2");
}

#[test]
fn two_sockets_share_an_address() {
    let first = bind("127.0.0.1:0".parse().expect("an address")).expect("a socket");
    bind(first.local_addr().expect("an address")).expect("a second socket");
    let first = listen("127.0.0.1:0".parse().expect("an address")).expect("a listener");
    listen(first.local_addr().expect("an address")).expect("a second listener");
}

#[test]
fn ipv4_and_ipv6_can_have_the_same_port() {
    // Another program may have the port for IPv4. That does not happen many times in a row, but if IPv6
    // took both, it would happen each time.
    let found = (0..20).any(|_| {
        let v6 = listen("[::]:0".parse().expect("an address")).expect("a listener");
        let port = v6.local_addr().expect("an address").port();
        listen(SocketAddr::new([0, 0, 0, 0].into(), port)).is_ok()
    });
    assert!(found, "IPv4 is free");
}

#[test]
fn a_message_that_is_too_long_is_dropped_and_an_empty_one_is_not() {
    let server = bind("127.0.0.1:0".parse().expect("an address")).expect("a socket");
    let client = UdpSocket::bind("127.0.0.1:0").expect("a client");
    let to = server.local_addr().expect("an address");
    for length in [RECEIVE + 1, RECEIVE, 0] {
        client.send_to(&vec![1; length], to).expect("sent");
    }
    let mut requests = Batch::<RECEIVE>::default();
    let mut lengths = Vec::new();
    while lengths.len() < 2 {
        receive(&mut requests, &server);
        lengths.extend(requests.messages().map(|(message, _)| message.len()));
    }
    assert_eq!(lengths, [RECEIVE, 0]);
}

#[test]
fn a_full_batch_takes_no_more() {
    let server = bind("127.0.0.1:0".parse().expect("an address")).expect("a socket");
    let client = UdpSocket::bind("127.0.0.1:0").expect("a client");
    client.send_to(b"x", server.local_addr().expect("an address")).expect("sent");
    let mut requests = Batch::<RECEIVE>::default();
    receive(&mut requests, &server);
    let peer = requests.messages().next().expect("a message").1;
    let mut replies = Batch::<SEND>::default();
    assert!(!replies.push(peer, |_| None));
    assert!((0..BATCH).all(|_| replies.push(peer, |_| Some(1))));
    assert!(replies.is_full() && !replies.push(peer, |_| Some(1)));
}
