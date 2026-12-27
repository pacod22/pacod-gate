//! Looks for other DHCP servers in the same network: asks as a device would, and reads what servers send.

use std::net::Ipv4Addr;

use crate::frame::{CLIENT_PORT, SERVER_PORT, packet_between};
use crate::message::{HEAD, Kind, Mac, Options, option, read_server};

/// Longest packet that is read.
pub const MAX_PACKET: usize = 1500;

/// The question, as a packet for everybody, with the real MAC address of the interface: some switches drop
/// others. `None` never happens: it is short.
pub fn question(mac: Mac, transaction: u32) -> Option<Vec<u8>> {
    let mut out = vec![0; HEAD];
    out[..3].copy_from_slice(&[1, 1, 6]);
    out[4..8].copy_from_slice(&transaction.to_be_bytes());
    // The answer must go to everybody: nobody has the address of this device.
    out[10] = 0x80;
    out[28..34].copy_from_slice(&mac);
    out[236..].copy_from_slice(&crate::message::COOKIE);
    out.extend([option::KIND, 1, Kind::Discover as u8]);
    out.extend([option::WANTED, 3, option::MASK, option::ROUTER, option::DNS, 255]);
    out.resize(300, 0);
    packet_between((Ipv4Addr::UNSPECIFIED, CLIENT_PORT), (Ipv4Addr::BROADCAST, SERVER_PORT), &out)
}

/// The server that has sent this packet, from the IPv4 header on. Every answer counts, also one to another
/// device: only a server sends one.
pub fn server(packet: &[u8]) -> Option<Ipv4Addr> {
    if packet.len() > MAX_PACKET {
        return None;
    }
    let start: &[u8; 20] = packet.first_chunk()?;
    let head = usize::from(start[0] & 15) * 4;
    // Ethernet can add bytes at the end. What the sender says can also be shorter than the head.
    let whole = packet.get(..usize::from(u16::from_be_bytes([start[2], start[3]])))?;
    // Version 4, in one piece, UDP.
    if start[0] >> 4 != 4 || head < start.len() || start[6] & 0x3f != 0 || start[7] != 0 || start[9] != 17 {
        return None;
    }
    let (udp, content) = whole.get(head..)?.split_first_chunk::<8>()?;
    if udp[..4] != [0, SERVER_PORT as u8, 0, CLIENT_PORT as u8] {
        return None;
    }
    let from = Ipv4Addr::from([start[12], start[13], start[14], start[15]]);
    let server = read_server(content)?.unwrap_or(from);
    let is_possible = !server.is_unspecified() && !server.is_multicast() && !server.is_broadcast();
    is_possible.then_some(server)
}

/// The options of an answer, with the server that it names.
pub(crate) fn named(found: Options) -> Option<Option<Ipv4Addr>> {
    let kind = found.kind?;
    if ![Kind::Offer, Kind::Ack, Kind::Nak].iter().any(|wanted| kind == [*wanted as u8]) {
        return None;
    }
    // A wrong one is still an answer of a server.
    Some(found.server.and_then(|server| <[u8; 4]>::try_from(server).ok()).map(Ipv4Addr::from))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{Message, Reply};

    const OTHER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);

    fn reply(kind: Kind, options: Vec<(u8, Vec<u8>)>) -> Vec<u8> {
        let none = Ipv4Addr::UNSPECIFIED;
        let mac = [2, 0, 0, 0, 0, 1];
        Reply { kind, transaction: 1, broadcast: true, current: none, yours: none, mac, options }.write()
    }

    fn sent(content: &[u8]) -> Vec<u8> {
        packet_between((OTHER, SERVER_PORT), (Ipv4Addr::BROADCAST, CLIENT_PORT), content).expect("short")
    }

    #[test]
    fn a_server_understands_the_question() {
        let mac = [2, 1, 2, 3, 4, 5];
        let packet = question(mac, 77).expect("short");
        assert_eq!(packet[12..24], [0, 0, 0, 0, 255, 255, 255, 255, 0, 68, 0, 67]);
        let message = Message::parse(&packet[28..]).expect("valid");
        assert_eq!((message.kind, message.mac, message.transaction), (Kind::Discover, mac, 77));
        assert!(message.broadcast);
        // The own question is no answer.
        assert_eq!(server(&packet), None);
    }

    /// Any device can send such packets, and each one must leave the process alive.
    #[test]
    fn a_packet_that_lies_about_its_length() {
        let sound = sent(&reply(Kind::Offer, Vec::new()));
        assert!(server(&sound).is_some());
        for length in 0..=sound.len() + 1 {
            let mut packet = sound.clone();
            packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
            for head in 0..16 {
                packet[0] = 0x40 | head;
                assert!(length == sound.len() && head == 5 || length > 268 || server(&packet).is_none());
            }
            assert!(length >= sound.len() || server(&sound[..length]).is_none());
        }
    }

    #[test]
    fn answers_name_their_server() {
        let named = vec![(option::SERVER, vec![192, 0, 2, 9])];
        for kind in [Kind::Offer, Kind::Ack, Kind::Nak] {
            assert_eq!(server(&sent(&reply(kind, named.clone()))), Some([192, 0, 2, 9].into()));
        }
        assert_eq!(server(&sent(&reply(Kind::Offer, Vec::new()))), Some(OTHER), "the sender of the packet");
        let mut good = sent(&reply(Kind::Offer, named));
        assert_eq!(server(&[&good[..], &[0; 9]].concat()), Some([192, 0, 2, 9].into()), "padding of Ethernet");
        assert_eq!(server(&sent(&reply(Kind::Request, Vec::new()))), None);
        assert_eq!(server(&sent(&reply(Kind::Offer, vec![(option::SERVER, vec![0; 4])]))), None);
        for end in 0..good.len() {
            assert_eq!(server(&good[..end]), None, "{end}");
        }
        // A part of a packet, another protocol, another port.
        for (at, value) in [(6, 0x20), (7, 1), (9, 6), (0, 0x65), (0, 0x41), (21, 53)] {
            let before = std::mem::replace(&mut good[at], value);
            assert_eq!(server(&good), None, "{at}");
            good[at] = before;
        }
    }
}
