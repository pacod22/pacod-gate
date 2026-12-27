//! DHCP messages (RFC 2131 and RFC 2132): only what a server on the same network needs.

use std::net::Ipv4Addr;

/// Longest message that is read. Devices send at most what fits into one Ethernet packet.
pub const MAX_MESSAGE: usize = 1500;
/// Shortest answer: some old devices ignore shorter ones, as BOOTP had this size.
const MIN_REPLY: usize = 300;
/// The part before the options, with the cookie.
pub(crate) const HEAD: usize = 240;
pub(crate) const COOKIE: [u8; 4] = [99, 130, 83, 99];
/// Where the fields for the name of the server and for a file are. Options can go on there.
const SERVER_NAME: std::ops::Range<usize> = 44..108;
const FILE: std::ops::Range<usize> = 108..236;
/// What every device accepts, and the most that fits into one Ethernet packet, with the headers of IP and
/// UDP.
const PACKET: std::ops::RangeInclusive<usize> = 576..=1500;
const HEADERS: usize = 28;
/// Longest client identifier: more is not possible in one option.
const MAX_ID: usize = 255;

/// A MAC address.
pub type Mac = [u8; 6];

/// Numbers of options.
pub mod option {
    /// The subnet mask.
    pub const MASK: u8 = 1;
    /// Routers.
    pub const ROUTER: u8 = 3;
    /// DNS servers.
    pub const DNS: u8 = 6;
    /// The name of the device.
    pub const HOST_NAME: u8 = 12;
    /// The domain in which names are searched.
    pub const DOMAIN: u8 = 15;
    /// The broadcast address.
    pub const BROADCAST: u8 = 28;
    /// The address that the device wants.
    pub const REQUESTED: u8 = 50;
    /// The lease time.
    pub const LEASE: u8 = 51;
    /// Where options go on.
    pub const OVERLOAD: u8 = 52;
    /// The kind of the message.
    pub const KIND: u8 = 53;
    /// The address of the server.
    pub const SERVER: u8 = 54;
    /// The options that the device wants.
    pub const WANTED: u8 = 55;
    /// The longest message that the device accepts.
    pub const LONGEST: u8 = 57;
    /// After this time, the device asks this server again.
    pub const RENEW: u8 = 58;
    /// After this time, it asks every server.
    pub const REBIND: u8 = 59;
    /// How the device wants to be recognised.
    pub const CLIENT_ID: u8 = 61;
    /// An address without an offer before.
    pub const RAPID_COMMIT: u8 = 80;
}

/// What a message is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "the names of the standard")]
pub enum Kind {
    Discover = 1,
    Offer,
    Request,
    Decline,
    Ack,
    Nak,
    Release,
    Inform,
}

impl Kind {
    fn new(number: u8) -> Option<Kind> {
        use Kind::{Ack, Decline, Discover, Inform, Nak, Offer, Release, Request};
        let all = [Discover, Offer, Request, Decline, Ack, Nak, Release, Inform];
        all.into_iter().find(|kind| *kind as u8 == number)
    }
}

/// How a device is recognised: by the identifier that it sends, or by its MAC address.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Client {
    /// Option 61, 2 to 255 bytes.
    Id(Vec<u8>),
    /// Without that option.
    Mac(Mac),
}

/// A message of a device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// What it is for.
    pub kind: Kind,
    /// Chosen by the device, for the answer.
    pub transaction: u32,
    /// The device cannot receive packets to an address that it does not have yet.
    pub broadcast: bool,
    /// The address that the device has and uses, or 0.0.0.0.
    pub current: Ipv4Addr,
    /// The MAC address.
    pub mac: Mac,
    /// Who it is.
    pub client: Client,
    /// The address that it wants.
    pub requested: Option<Ipv4Addr>,
    /// The server that it has chosen.
    pub server: Option<Ipv4Addr>,
    /// What it calls itself. Nothing about it is checked.
    pub name: Option<Vec<u8>>,
    /// The options that it wants. Without this list, it did not say so.
    pub wanted: Option<Vec<u8>>,
    /// Longest answer that it accepts, in bytes.
    pub room: usize,
    /// It wants an address without an offer before.
    pub rapid_commit: bool,
}

impl Message {
    /// Reads what a device has sent. `None` if it is damaged, comes through a relay, or is no message to
    /// a server.
    pub fn parse(bytes: &[u8]) -> Option<Message> {
        if bytes.len() > MAX_MESSAGE {
            return None;
        }
        let (head, options) = bytes.split_first_chunk::<HEAD>()?;
        // A request, Ethernet, addresses of 6 bytes. Hops and `giaddr` are set by relays.
        if head[..4] != [1, 1, 6, 0] || head[24..28] != [0; 4] || head[236..] != COOKIE {
            return None;
        }
        let found = Options::all(head, options)?;
        let mac: Mac = *head[28..].first_chunk()?;
        // Not a single device: such an address would send the answer to many.
        if mac[0] & 1 != 0 || mac == [0; 6] {
            return None;
        }
        let client = match found.id {
            Some(id) if id.len() > MAX_ID => return None,
            // Shorter ones are against the standard, and cannot tell devices apart.
            Some(id) if id.len() >= 2 => Client::Id(id),
            _ => Client::Mac(mac),
        };
        Some(Message {
            kind: Kind::new(one(&found.kind?)?)?,
            transaction: u32::from_be_bytes(*head[4..].first_chunk()?),
            broadcast: head[10] & 0x80 != 0,
            current: Ipv4Addr::from(*head[12..].first_chunk::<4>()?),
            mac,
            client,
            requested: optional(found.requested)?,
            server: optional(found.server)?,
            name: found.name.filter(|name| !name.is_empty()),
            wanted: found.wanted,
            room: found.room.clamp(*PACKET.start(), *PACKET.end()) - HEADERS,
            rapid_commit: found.rapid_commit,
        })
    }

    /// Whether the device has use for an option.
    pub fn wants(&self, number: u8) -> bool {
        self.wanted.as_ref().is_none_or(|wanted| wanted.contains(&number))
    }
}

/// What a device calls itself as one part of a DNS name: small letters, digits and `-`, without the
/// domain. `None` if nothing is left, and for names of services, which start with an underscore.
pub fn label(name: &[u8]) -> Option<String> {
    let first = name.split(|byte| *byte == b'.').next().filter(|first| !first.starts_with(b"_"))?;
    let fits = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'-';
    let text: String =
        first.iter().filter(|byte| fits(byte)).map(|byte| char::from(byte.to_ascii_lowercase())).collect();
    let text = text.trim_start_matches('-');
    // Only ASCII, so every place is the border of a letter.
    let text = text[..text.len().min(63)].trim_end_matches('-');
    (!text.is_empty()).then(|| text.into())
}

/// Whether a device must not have this name: programs ask for these to find their settings, or mean
/// themselves. `name` is a [`label`].
pub fn is_refused(name: &str) -> bool {
    matches!(name, "wpad" | "isatap" | "autoconf" | "autodiscover" | "localhost")
}

/// The server that an answer names. `None` if this is no answer of a server.
pub(crate) fn read_server(bytes: &[u8]) -> Option<Option<Ipv4Addr>> {
    let (head, options) = bytes.split_first_chunk::<HEAD>()?;
    if head[..3] != [2, 1, 6] || head[236..] != COOKIE {
        return None;
    }
    crate::search::named(Options::all(head, options)?)
}

/// `Some(None)` for a missing address, `None` for a wrong one.
fn optional(bytes: Option<Vec<u8>>) -> Option<Option<Ipv4Addr>> {
    match bytes {
        None => Some(None),
        Some(bytes) => Some(Some(<[u8; 4]>::try_from(bytes).ok()?.into())),
    }
}

fn one(bytes: &[u8]) -> Option<u8> {
    match bytes {
        [byte] => Some(*byte),
        _ => None,
    }
}

/// The options that matter. One that is there several times is one long option (RFC 3396).
#[derive(Default)]
pub(crate) struct Options {
    pub(crate) kind: Option<Vec<u8>>,
    requested: Option<Vec<u8>>,
    pub(crate) server: Option<Vec<u8>>,
    id: Option<Vec<u8>>,
    name: Option<Vec<u8>>,
    wanted: Option<Vec<u8>>,
    room: usize,
    rapid_commit: bool,
    overload: u8,
}

impl Options {
    /// All options of a message.
    fn all(head: &[u8; HEAD], options: &[u8]) -> Option<Options> {
        let mut found = Options::default();
        found.read(options)?;
        // Only the options themselves can say so, not what is read then.
        let overload = found.overload;
        if overload & 1 != 0 {
            found.read(&head[FILE])?;
        }
        if overload & 2 != 0 {
            found.read(&head[SERVER_NAME])?;
        }
        Some(found)
    }

    /// Reads one field with options. `None` if one of them is cut off.
    fn read(&mut self, mut rest: &[u8]) -> Option<()> {
        while let [number, more @ ..] = rest {
            match number {
                // Padding.
                0 => {
                    rest = more;
                    continue;
                }
                255 => break,
                _ => {}
            }
            let (length, more) = more.split_first()?;
            let (value, more) = more.split_at_checked(usize::from(*length))?;
            rest = more;
            let place = match *number {
                option::KIND => &mut self.kind,
                option::REQUESTED => &mut self.requested,
                option::SERVER => &mut self.server,
                option::CLIENT_ID => &mut self.id,
                option::HOST_NAME => &mut self.name,
                option::WANTED => &mut self.wanted,
                option::LONGEST => {
                    // A wrong one is no reason to leave a device without an address.
                    self.room = <[u8; 2]>::try_from(value).map_or(0, |value| u16::from_be_bytes(value).into());
                    continue;
                }
                option::RAPID_COMMIT => {
                    self.rapid_commit = true;
                    continue;
                }
                option::OVERLOAD => {
                    self.overload = one(value)?;
                    continue;
                }
                _ => continue,
            };
            place.get_or_insert_default().extend(value);
        }
        Some(())
    }
}

/// An answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// `Offer`, `Ack` or `Nak`.
    pub kind: Kind,
    /// As in the message.
    pub transaction: u32,
    /// As in the message; always in a `Nak`.
    pub broadcast: bool,
    /// As in the message.
    pub current: Ipv4Addr,
    /// The address for the device, or 0.0.0.0.
    pub yours: Ipv4Addr,
    /// As in the message.
    pub mac: Mac,
    /// Options in the order in which they are sent. Each has at most 255 bytes.
    pub options: Vec<(u8, Vec<u8>)>,
}

impl Reply {
    /// The number of bytes without the padding.
    pub(crate) fn length(&self) -> usize {
        HEAD + 3 + self.options.iter().map(|(_, value)| 2 + value.len()).sum::<usize>() + 1
    }

    /// The bytes of the answer.
    pub fn write(&self) -> Vec<u8> {
        let mut out = vec![0; HEAD];
        out[..3].copy_from_slice(&[2, 1, 6]);
        out[4..8].copy_from_slice(&self.transaction.to_be_bytes());
        out[10] = if self.broadcast { 0x80 } else { 0 };
        out[12..16].copy_from_slice(&self.current.octets());
        out[16..20].copy_from_slice(&self.yours.octets());
        out[28..34].copy_from_slice(&self.mac);
        out[236..].copy_from_slice(&COOKIE);
        out.extend([option::KIND, 1, self.kind as u8]);
        for (number, value) in &self.options {
            if value.is_empty() {
                out.extend([*number, 0]);
            }
            for part in value.chunks(255) {
                out.extend([*number, part.len() as u8]);
                out.extend(part);
            }
        }
        out.push(255);
        out.resize(out.len().max(MIN_REPLY), 0);
        out
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// What a device sends.
    pub(crate) fn request(kind: Kind, mac: Mac, options: &[(u8, &[u8])]) -> Vec<u8> {
        let mut out = vec![0; HEAD];
        out[..3].copy_from_slice(&[1, 1, 6]);
        out[4..8].copy_from_slice(&[1, 2, 3, 4]);
        out[28..34].copy_from_slice(&mac);
        out[236..].copy_from_slice(&COOKIE);
        for (number, value) in [(option::KIND, &[kind as u8][..])].iter().chain(options) {
            out.extend([*number, value.len() as u8]);
            out.extend(*value);
        }
        out.push(255);
        out
    }

    const MAC: Mac = [2, 0, 0, 0, 0, 1];

    #[test]
    fn a_message_is_read() {
        let mut bytes = request(
            Kind::Request,
            MAC,
            &[
                (option::REQUESTED, &[192, 0, 2, 9]),
                (option::SERVER, &[192, 0, 2, 1]),
                (option::HOST_NAME, b"tv"),
                (99, b"x"),
            ],
        );
        bytes[10] = 0x80;
        let message = Message::parse(&bytes).expect("valid");
        assert_eq!((message.kind, message.transaction, message.broadcast), (Kind::Request, 0x0102_0304, true));
        assert_eq!((message.mac, &message.client), (MAC, &Client::Mac(MAC)));
        assert_eq!(message.requested, Some([192, 0, 2, 9].into()));
        assert_eq!(message.server, Some([192, 0, 2, 1].into()));
        assert_eq!(message.name.as_deref(), Some(&b"tv"[..]));
    }

    #[test]
    fn options_can_be_split_and_go_on_in_other_fields() {
        // RFC 3396: the parts belong together, also over several fields.
        let mut bytes = request(Kind::Discover, MAC, &[(option::OVERLOAD, &[3]), (option::CLIENT_ID, b"\0ab")]);
        bytes[FILE][..6].copy_from_slice(&[61, 2, b'c', b'd', 0, 255]);
        bytes[SERVER_NAME][..5].copy_from_slice(&[12, 2, b't', b'v', 255]);
        let message = Message::parse(&bytes).expect("valid");
        assert_eq!(message.client, Client::Id(b"\0abcd".into()));
        assert_eq!(message.name.as_deref(), Some(&b"tv"[..]));
        // Without the option, they are only names.
        let mut bytes = request(Kind::Discover, MAC, &[]);
        bytes[FILE][..5].copy_from_slice(&[61, 3, b'a', b'b', b'c']);
        assert_eq!(Message::parse(&bytes).expect("valid").client, Client::Mac(MAC));
    }

    #[test]
    fn what_a_device_accepts() {
        let read = |options: &[(u8, &[u8])]| Message::parse(&request(Kind::Discover, MAC, options)).expect("valid");
        let plain = read(&[]);
        assert_eq!((plain.room, plain.rapid_commit, plain.wants(66)), (548, false, true));
        let more = read(&[(option::LONGEST, &[4, 0]), (option::RAPID_COMMIT, b""), (option::WANTED, &[1, 3])]);
        assert_eq!((more.room, more.rapid_commit, more.wants(3), more.wants(66)), (996, true, true, false));
        for (wrong, room) in [(&[0, 1][..], 548), (&[255, 255], 1472), (&[1], 548), (&[], 548)] {
            assert_eq!(read(&[(option::LONGEST, wrong)]).room, room);
        }
    }

    #[test]
    fn names_of_devices() {
        for (name, wanted) in [
            (&b"TV"[..], Some("tv")),
            (b"Anna's iPhone", Some("annasiphone")),
            (b"pc.example.com", Some("pc")),
            (b"-a_b-\xc3\xa4-", Some("ab")),
            (b".x", None),
            (b"--", None),
            (b"\0\n\x1b[2J", Some("2j")),
            (b"", None),
        ] {
            assert_eq!(label(name).as_deref(), wanted, "{name:?}");
        }
        assert_eq!(label(&[b'a'; 200]).expect("a name").len(), 63);
        assert_eq!(label(&[&[b'a'; 62][..], b"-bc"].concat()).expect("a name"), "a".repeat(62));
    }

    #[test]
    fn a_useless_identifier_does_not_keep_a_device_out() {
        for id in [&b""[..], b"x"] {
            let bytes = request(Kind::Discover, MAC, &[(option::CLIENT_ID, id)]);
            assert_eq!(Message::parse(&bytes).expect("valid").client, Client::Mac(MAC));
        }
        let bytes = request(Kind::Discover, MAC, &[(option::CLIENT_ID, &[7; 200]), (option::CLIENT_ID, &[7; 56])]);
        assert_eq!(Message::parse(&bytes), None);
    }

    #[test]
    fn damaged_messages_and_relays_are_refused() {
        let good = request(Kind::Discover, MAC, &[(option::REQUESTED, &[192, 0, 2, 9])]);
        assert!(Message::parse(&good).is_some());
        for length in 0..good.len() - 1 {
            // Without its end, a message counts only if no option is cut.
            let is_whole = [HEAD + 3, HEAD + 9].contains(&length);
            assert_eq!(Message::parse(&good[..length]).is_some(), is_whole, "{length}");
        }
        for (at, value) in [(0, 2), (1, 6), (2, 16), (3, 1), (27, 1), (28, 1), (236, 0), (242, 0), (242, 9), (241, 2)] {
            let mut bytes = good.clone();
            bytes[at] = value;
            assert_eq!(Message::parse(&bytes), None, "{at}");
        }
        assert_eq!(Message::parse(&request(Kind::Discover, [0; 6], &[])), None);
        for wrong in [(option::REQUESTED, &[1, 2, 3][..]), (option::SERVER, &[1; 5]), (option::OVERLOAD, &[])] {
            assert_eq!(Message::parse(&request(Kind::Discover, MAC, &[wrong])), None);
        }
        let mut long = good;
        long.resize(MAX_MESSAGE + 1, 0);
        assert_eq!(Message::parse(&long), None);
    }

    #[test]
    fn an_answer_has_the_form_of_the_standard() {
        let reply = Reply {
            kind: Kind::Offer,
            transaction: 0x0102_0304,
            broadcast: true,
            current: [0; 4].into(),
            yours: [192, 0, 2, 9].into(),
            mac: MAC,
            options: vec![(option::SERVER, vec![192, 0, 2, 1])],
        };
        let bytes = reply.write();
        assert_eq!(bytes.len(), MIN_REPLY);
        assert_eq!(bytes[..12], [2, 1, 6, 0, 1, 2, 3, 4, 0, 0, 0x80, 0]);
        assert_eq!(bytes[16..20], [192, 0, 2, 9]);
        assert_eq!(bytes[236..250], [99, 130, 83, 99, 53, 1, 2, 54, 4, 192, 0, 2, 1, 255]);
    }
}
