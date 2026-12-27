//! What the kernel says about addresses, compared with its own files.

use pacod_gate_sys::neighbour::Neighbours;

#[test]
fn an_interface_that_does_not_exist_has_no_name() {
    assert_eq!(Neighbours::open().expect("a connection").name(0), None);
    assert_eq!(Neighbours::open().expect("a connection").name(u32::MAX), None);
    let name = Neighbours::open().expect("a connection").name(1).expect("the loopback interface");
    assert!(name.starts_with(b"lo"));
}

#[test]
fn an_unknown_neighbour_has_no_mac_address() {
    let mut neighbours = Neighbours::open().expect("a connection");
    for address in ["192.0.2.77", "2001:db8::77", "127.0.0.1"] {
        assert_eq!(neighbours.mac(address.parse().expect("an address"), 1), None, "{address}");
    }
}

#[test]
#[cfg(target_os = "linux")]
fn the_kernel_knows_the_gateway() {
    use std::net::{Ipv4Addr, UdpSocket};
    use std::time::Duration;

    let mut neighbours = Neighbours::open().expect("a connection");
    assert_eq!(neighbours.interface([127, 0, 0, 1].into()), Some(1));

    let routes = std::fs::read_to_string("/proc/net/route").expect("the routes");
    let gateway = routes.lines().skip(1).find_map(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        let gateway = u32::from_str_radix(words[2], 16).ok().filter(|&gateway| gateway != 0)?;
        Some((words[0].to_owned(), Ipv4Addr::from(gateway.to_ne_bytes())))
    });
    let Some((device, gateway)) = gateway else {
        eprintln!("skipped: this system has no gateway");
        return;
    };
    let interface = neighbours.interface(gateway.into()).expect("a route");
    let name = Neighbours::open().expect("a connection").name(interface).expect("a name");
    assert_eq!(String::from_utf8_lossy(&name).trim_end_matches('\0'), device);

    let socket = UdpSocket::bind("0.0.0.0:0").expect("a socket");
    for _ in 0..100 {
        // Makes the kernel look for the neighbour.
        let _ = socket.send_to(b"", (gateway, 9));
        std::thread::sleep(Duration::from_millis(20));
        if neighbours.mac(gateway.into(), interface).is_some() {
            break;
        }
    }
    let mac = neighbours.mac(gateway.into(), interface).expect("the gateway has answered");
    let text = mac.map(|byte| format!("{byte:02x}")).join(":");
    let table = std::fs::read_to_string("/proc/net/arp").expect("the table");
    let line = table.lines().find(|line| line.starts_with(&format!("{gateway} "))).expect("the gateway");
    assert!(line.contains(&text), "{text}: {line}");
}
