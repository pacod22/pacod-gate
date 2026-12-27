use std::sync::atomic::{AtomicU32, Ordering};

use pacod_gate_config::Config;
use pacod_gate_qlog::{Cause, Status};

use super::*;
use crate::link::DhcpLease;

const NOW: i64 = 1_800_000_000;
const A: Mac = [0x28, 0x6f, 0xb9, 0, 0, 1];
const B: Mac = [0x28, 0x6f, 0xb9, 0, 0, 2];

#[derive(Default)]
struct Table {
    macs: HashMap<IpAddr, Mac>,
    questions: usize,
}

impl Table {
    fn new(macs: &[(&str, Mac)]) -> Table {
        Table { macs: macs.iter().map(|(text, mac)| (address(text), *mac)).collect(), questions: 0 }
    }
}

impl Lookup for Table {
    fn mac(&mut self, address: IpAddr) -> Option<Mac> {
        self.questions += 1;
        self.macs.get(&address).copied()
    }
}

struct Place(PathBuf);

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn place() -> (Place, Store) {
    static NUMBER: AtomicU32 = AtomicU32::new(0);
    let number = NUMBER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("pacod-gate-devices-{}-{number}", std::process::id()));
    let store = Store::new(&path);
    for part in ["control", "lists"] {
        std::fs::create_dir_all(path.join(part)).expect("a directory");
    }
    (Place(path), store)
}

fn address(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

fn record(client: IpAddr, time: i64) -> Record {
    Record {
        time: time * 1000,
        client: Some(client),
        name: None,
        qtype: 1,
        status: Status::Forwarded,
        rcode: 0,
        cause: Cause::None,
        version: 1,
        micros: 1,
    }
}

/// A query at this moment, which is read at once.
fn ask(devices: &mut Devices, table: &mut Table, client: &str, now: i64) {
    devices.add(&[record(address(client), now)], now, table);
}

fn config(text: &str) -> Config {
    Config::parse(&format!("{text}\n[[upstream]]\nurl = \"udp://192.0.2.53\"\n")).expect("a configuration")
}

fn show(devices: &Devices, text: &str, now: i64) -> Overview {
    let (_place, store) = place();
    devices.show(&store, &config(text), &[], &mut Makers::default(), now)
}

/// For each device: its MAC address, its addresses, first and last contact.
fn seen(devices: &Devices, now: i64) -> Vec<(Option<String>, Vec<String>, i64, i64)> {
    let each = |device: Device| {
        let mut addresses: Vec<_> = device.addresses.iter().map(|entry| entry.address.to_string()).collect();
        addresses.sort();
        (device.mac, addresses, device.first - NOW, device.last - NOW)
    };
    show(devices, "", now).devices.into_iter().map(each).collect()
}

fn text(mac: Mac) -> Option<String> {
    Some(mac.map(|byte| format!("{byte:02x}")).join(":"))
}

#[test]
fn a_device_with_several_addresses_appears_once() {
    let mut table = Table::new(&[("192.0.2.1", A), ("2001:db8::1", A), ("fe80::1", A), ("192.0.2.2", B)]);
    let mut devices = Devices::default();
    for (at, client) in (0..).zip(["192.0.2.1", "2001:db8::1", "192.0.2.2", "fe80::1", "::ffff:192.0.2.1"]) {
        ask(&mut devices, &mut table, client, NOW + at);
    }
    let addresses = ["192.0.2.1", "2001:db8::1", "fe80::1"].map(String::from).to_vec();
    assert_eq!(seen(&devices, NOW), [(text(A), addresses, 0, 4), (text(B), vec!["192.0.2.2".into()], 2, 2)]);
}

#[test]
fn a_mac_address_that_is_known_later_joins_what_belongs_together() {
    let mut table = Table::new(&[("2001:db8::1", A)]);
    let mut devices = Devices::default();
    ask(&mut devices, &mut table, "192.0.2.1", NOW);
    ask(&mut devices, &mut table, "2001:db8::1", NOW + 5);
    assert_eq!(seen(&devices, NOW).len(), 2);
    table.macs.insert(address("192.0.2.1"), A);
    ask(&mut devices, &mut table, "192.0.2.1", NOW + 30);
    assert_eq!(seen(&devices, NOW).len(), 2, "not asked again so soon");
    ask(&mut devices, &mut table, "192.0.2.1", NOW + 60);
    assert_eq!(seen(&devices, NOW), [(text(A), vec!["192.0.2.1".into(), "2001:db8::1".into()], 0, 60)]);
    // Quiet, and gone from the table of the kernel: still the same device.
    table.macs.clear();
    ask(&mut devices, &mut table, "192.0.2.1", NOW + 5000);
    assert_eq!(seen(&devices, NOW).len(), 1);
}

#[test]
fn an_address_that_changes_hands_leaves_the_old_device() {
    let mut table = Table::new(&[("192.0.2.1", A)]);
    let mut devices = Devices::default();
    ask(&mut devices, &mut table, "192.0.2.1", NOW);
    table.macs.insert(address("192.0.2.1"), B);
    ask(&mut devices, &mut table, "192.0.2.1", NOW + 700);
    assert_eq!(seen(&devices, NOW), [(text(B), vec!["192.0.2.1".into()], 700, 700), (text(A), vec![], 0, 0)]);
}

#[test]
fn old_queries_do_not_name_the_device_that_has_the_address_now() {
    let mut table = Table::new(&[("192.0.2.1", B)]);
    let mut devices = Devices::default();
    devices.add(&[record(address("192.0.2.1"), NOW)], NOW + 3600, &mut table);
    assert_eq!((table.questions, seen(&devices, NOW)), (0, vec![(None, vec!["192.0.2.1".into()], 0, 0)]));
    // A clock that was not set yet, and one that was ahead.
    devices.add(&[record(address("192.0.2.2"), 1000)], NOW, &mut table);
    devices.add(&[record(address("192.0.2.3"), NOW + 9 * DAY)], NOW, &mut table);
    assert_eq!(seen(&devices, NOW).len(), 2);
    assert_eq!(seen(&devices, NOW)[0].3, 0);
}

#[test]
fn the_kernel_is_not_asked_for_every_query() {
    let mut table = Table::new(&[("192.0.2.1", A)]);
    let mut devices = Devices::default();
    for at in 0..600 {
        ask(&mut devices, &mut table, "192.0.2.1", NOW + at);
    }
    assert_eq!(table.questions, 1);
}

#[test]
fn old_entries_go_without_any_query() {
    let mut table = Table::new(&[("192.0.2.1", A), ("2001:db8::1", A), ("192.0.2.2", B)]);
    let mut devices = Devices::default();
    ask(&mut devices, &mut table, "2001:db8::1", NOW);
    ask(&mut devices, &mut table, "192.0.2.2", NOW + DAY);
    ask(&mut devices, &mut table, "198.51.100.1", NOW + DAY);
    ask(&mut devices, &mut table, "192.0.2.1", NOW + 9 * DAY);
    devices.expire(NOW + 10 * DAY, 10);
    assert_eq!(devices.entries.len(), 3);
    devices.expire(NOW + 10 * DAY + 1, 10);
    assert_eq!(devices.entries[&Key::Mac(A)].addresses.len(), 1, "each address counts for itself");
    assert_eq!(devices.entries[&Key::Mac(A)].contact.first, NOW, "the device does not");
    // A shorter period counts at once, for what is shown even sooner.
    assert_eq!(show(&devices, "devices.days = 8", NOW + 10 * DAY).devices.len(), 1);
    devices.expire(NOW + 10 * DAY, 8);
    assert_eq!((devices.entries.len(), devices.homes.len(), devices.asked.len()), (1, 1, 1));
    // A clock that is not set removes nothing.
    devices.expire(0, 1);
    assert_eq!(devices.entries.len(), 1);
    devices.expire(NOW + 99 * DAY, 8);
    assert!(devices.entries.is_empty() && devices.homes.is_empty() && devices.asked.is_empty());
}

#[test]
fn invented_senders_do_not_push_out_real_devices() {
    let mut table = Table::new(&[("192.0.2.1", A)]);
    let mut devices = Devices::default();
    ask(&mut devices, &mut table, "192.0.2.1", NOW);
    let invented = |number: u32| record(IpAddr::V4((0x0a00_0000 + number).into()), NOW + 1);
    for part in 0..40 {
        let records: Vec<_> = (part * 500..(part + 1) * 500).map(invented).collect();
        devices.add(&records, NOW + 1, &mut table);
        assert!(devices.entries.len() <= MAX_DEVICES);
    }
    assert!(devices.entries.contains_key(&Key::Mac(A)));
    assert_eq!((devices.homes.len(), devices.asked.len()), (MAX_DEVICES, MAX_DEVICES));
    // Many addresses of one device, as with the changing ones of IPv6.
    for number in 0..100u16 {
        let client = IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, number]);
        table.macs.insert(client, B);
        devices.add(&[record(client, NOW + 2 + i64::from(number))], NOW + 2 + i64::from(number), &mut table);
    }
    assert_eq!(devices.entries[&Key::Mac(B)].addresses.len(), MAX_OWN);
    assert!(devices.entries[&Key::Mac(B)].addresses.contains_key(&address("2001:db8::63")), "the latest stay");
}

#[test]
fn the_largest_overview_survives_a_restart() {
    let (_place, store) = place();
    let mut devices = Devices::default();
    for number in 0..MAX_DEVICES as u16 {
        let [high, low] = number.to_be_bytes();
        let mac = [0x28, 0x6f, 0xb9, 0xff, high, low];
        for part in 0..3 {
            let client = IpAddr::from([0x2001, 0xdb8, 0xffff, 0xffff, 0xffff, 0xffff, 0xf000 + part, number]);
            devices.add(&[record(client, NOW)], NOW, &mut Table { macs: [(client, mac)].into(), questions: 0 });
        }
    }
    assert!(devices.homes.len() <= MAX_ADDRESSES && devices.homes.len() > MAX_ADDRESSES - 3);
    devices.save(&store);
    let size = std::fs::metadata(Devices::file(&store)).expect("a file").len();
    assert!(size < MAX_FILE / 4, "{size}");
    let again = Devices::load(&store);
    assert_eq!(seen(&again, NOW).len(), devices.entries.len());
    assert_eq!(again.homes, devices.homes);
    // Damaged: it begins anew.
    std::fs::write(Devices::file(&store), "[{").expect("written");
    assert!(Devices::load(&store).entries.is_empty());
    devices.forget(&store).expect("removed");
    devices.forget(&store).expect("nothing to remove");
    assert!(devices.entries.is_empty() && !Devices::file(&store).exists());
}

#[test]
fn what_the_log_hides_is_not_shown() {
    let mut devices = Devices::default();
    ask(&mut devices, &mut Table::new(&[("192.0.2.1", [0x2a, 0, 0, 0, 0, 1])]), "192.0.2.1", NOW);
    for level in ["no-clients", "anonymous", "counters", "off"] {
        assert_eq!(show(&devices, &format!("log.level = \"{level}\""), NOW), Overview::default());
    }
    assert_eq!(show(&devices, "devices.days = 0", NOW), Overview::default());
    let own = "log.level = \"no-domains\"\n[[record]]\nname = \"tv.home.arpa\"\ntype = \"A\"\ndata = \"192.0.2.1\"";
    let shown = show(&devices, own, NOW);
    assert_eq!(shown.days, Some(30));
    assert_eq!(shown.devices[0].names, ["tv.home.arpa"]);
    assert!(shown.devices[0].private && shown.devices[0].manufacturer.is_none());
}

#[test]
fn names_from_leases_come_after_own_records() {
    let mut devices = Devices::default();
    ask(&mut devices, &mut Table::new(&[("2001:db8::1", A), ("192.0.2.2", B)]), "2001:db8::1", NOW);
    let lease = |last: u8, mac: Option<&str>, name: &str| DhcpLease {
        interface: "eth0".into(),
        address: [192, 0, 2, last].into(),
        mac: mac.map(String::from),
        name: Some(name.into()),
        fixed: false,
        until: None,
    };
    let (_place, store) = place();
    let own = config("[[record]]\nname = \"own.home.arpa\"\ntype = \"AAAA\"\ndata = \"2001:db8::1\"");
    let mac = A.map(|byte| format!("{byte:02x}")).join(":");
    let leases = [lease(9, Some(&mac), "tv"), lease(2, None, "radio")];
    // The device asks over IPv6, and is known by its MAC address.
    let shown = devices.show(&store, &own, &leases, &mut Makers::default(), NOW);
    assert_eq!(shown.devices[0].names, ["own.home.arpa", "tv"]);
}
