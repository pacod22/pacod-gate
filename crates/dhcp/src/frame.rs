//! IPv4 packets with UDP, for devices that the system cannot reach yet because they have no address.

use std::net::Ipv4Addr;

use crate::message::Mac;

/// The port of the server.
pub const SERVER_PORT: u16 = 67;
/// The port of devices.
pub const CLIENT_PORT: u16 = 68;
const IP: usize = 20;
const UDP: usize = 8;
/// The length of an ARP message.
pub const ARP: usize = 28;

/// A packet from the server to a device, without the part for Ethernet. `None` if the content is too long
/// for one packet.
pub fn packet(from: Ipv4Addr, to: Ipv4Addr, content: &[u8]) -> Option<Vec<u8>> {
    packet_between((from, SERVER_PORT), (to, CLIENT_PORT), content)
}

/// The same with any ports.
pub(crate) fn packet_between(from: (Ipv4Addr, u16), to: (Ipv4Addr, u16), content: &[u8]) -> Option<Vec<u8>> {
    let length = u16::try_from(IP + UDP + content.len()).ok()?;
    let udp = length - IP as u16;
    let mut out = Vec::with_capacity(length.into());
    // Version 4, 5 words, priority as for other control messages, one whole packet, 64 hops, UDP.
    out.extend([0x45, 0xc0]);
    out.extend(length.to_be_bytes());
    out.extend([0, 0, 0x40, 0, 64, 17, 0, 0]);
    out.extend(from.0.octets());
    out.extend(to.0.octets());
    let sum = checksum(0, &out);
    out[10..12].copy_from_slice(&sum.to_be_bytes());

    out.extend(from.1.to_be_bytes());
    out.extend(to.1.to_be_bytes());
    out.extend(udp.to_be_bytes());
    out.extend([0, 0]);
    out.extend(content);
    // Both addresses, the protocol and the length belong to it (RFC 768).
    let sum = checksum(17 + u32::from(udp), &out[12..]);
    // 0 would say that there is none.
    let sum = if sum == 0 { 0xffff } else { sum };
    out[IP + 6..IP + 8].copy_from_slice(&sum.to_be_bytes());
    Some(out)
}

/// A question to the whole network: who has this address? The part for Ethernet is missing.
pub fn question(mac: Mac, from: Ipv4Addr, about: Ipv4Addr) -> [u8; ARP] {
    let mut out = [0; ARP];
    // Ethernet, IPv4, addresses with 6 and 4 bytes, a question.
    out[..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
    out[8..14].copy_from_slice(&mac);
    out[14..18].copy_from_slice(&from.octets());
    out[24..].copy_from_slice(&about.octets());
    out
}

/// Who has an address, according to any ARP message: also somebody who asks has one.
pub fn holder(bytes: &[u8]) -> Option<(Ipv4Addr, Mac)> {
    let bytes = bytes.first_chunk::<ARP>()?;
    if bytes[..6] != [0, 1, 8, 0, 6, 4] {
        return None;
    }
    let address = Ipv4Addr::from(*bytes[14..].first_chunk::<4>()?);
    // Whoever only wants to know whether an address is free does not have it yet.
    (!address.is_unspecified()).then_some((address, *bytes[8..].first_chunk()?))
}

/// The checksum of the Internet (RFC 1071).
fn checksum(start: u32, bytes: &[u8]) -> u16 {
    let word = |pair: &[u8]| u32::from(pair[0]) << 8 | u32::from(pair.get(1).copied().unwrap_or(0));
    // At most 32768 words, so this cannot overflow.
    let mut sum = start + bytes.chunks(2).map(word).sum::<u32>();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_has_an_address() {
        let (mac, from, about) = ([2, 0, 0, 0, 0, 1], [192, 0, 2, 1].into(), [192, 0, 2, 9].into());
        let mut message = question(mac, from, about);
        assert_eq!(message[..8], [0, 1, 8, 0, 6, 4, 0, 1]);
        assert_eq!(message[24..], [192, 0, 2, 9]);
        // Ethernet makes it longer.
        assert_eq!(holder(&[&message[..], &[0; 18]].concat()), Some((from, mac)));
        assert_eq!(holder(&message[..27]), None);
        message[14..18].fill(0);
        assert_eq!(holder(&message), None);
        assert_eq!(holder(&[1; 28]), None);
    }

    #[test]
    fn checksums_are_right() {
        // The example of RFC 1071.
        assert_eq!(checksum(0, &[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]), !0xddf2);
        for content in [&b""[..], b"x", b"even", b"odd length"] {
            let packet = packet([192, 0, 2, 1].into(), [192, 0, 2, 9].into(), content).expect("short");
            assert_eq!(packet.len(), 28 + content.len());
            // Over everything with its checksum, the result is 0.
            assert_eq!(checksum(0, &packet[..IP]), 0);
            // The UDP sum also covers its own header, but not that of IP before the addresses.
            let udp = (UDP + content.len()) as u32;
            assert_eq!(checksum(17 + udp, &packet[12..]), 0);
            assert_eq!(packet[IP..IP + 4], [0, 67, 0, 68]);
        }
        assert_eq!(packet([0; 4].into(), [0; 4].into(), &[0; 65_508]), None);
    }
}
