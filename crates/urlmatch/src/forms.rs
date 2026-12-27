//! Every meaning that a server could see in a path.

/// Most meanings of one text. More need tricks that no honest address contains.
const MAX_FORMS: usize = 64;
/// Most bytes of all meanings together; this limits the work for one request.
const MAX_BYTES: usize = 64 << 10;

/// One thing that some servers do. Each makes a text shorter or removes a character for good, so
/// repeating them comes to an end.
type Step = fn(&[u8]) -> Option<Vec<u8>>;

/// All forms of a path, the sent one first. `None` if there are too many, or if one contains
/// control characters.
pub(crate) fn of_path(path: &[u8]) -> Option<Vec<Vec<u8>>> {
    const STEPS: [Step; 9] =
        [decode, decode_segments, old_notations, backslashes, parameters, slashes, dots, endings, cut];
    closure(path, &STEPS).filter(|forms| !forms.iter().flatten().any(u8::is_ascii_control))
}

/// All forms of a name or a value in a query. Texts of several lines are usual there.
pub(crate) fn of_value(value: &[u8]) -> Option<Vec<Vec<u8>>> {
    closure(value, &[decode, old_notations, plus])
}

/// Applies all steps in every order until nothing new appears.
fn closure(text: &[u8], steps: &[Step]) -> Option<Vec<Vec<u8>>> {
    let mut found = vec![text.to_vec()];
    let mut bytes = text.len();
    let mut next = 0;
    while next < found.len() {
        for step in steps {
            let Some(form) = step(&found[next]).filter(|form| !found.contains(form)) else { continue };
            bytes += form.len();
            if found.len() == MAX_FORMS || bytes > MAX_BYTES.max(text.len()) {
                return None;
            }
            found.push(form);
        }
        next += 1;
    }
    Some(found)
}

fn hex(digits: &[u8]) -> Option<u32> {
    digits.iter().try_fold(0, |value, digit| Some(value << 4 | char::from(*digit).to_digit(16)?))
}

/// Replaces `%XX`, unless `keep` wants to have it as it is. What is not a number stays.
fn decode_unless(text: &[u8], keep: impl Fn(u8) -> bool) -> Option<Vec<u8>> {
    if !text.contains(&b'%') {
        return None;
    }
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some((first, tail)) = rest.split_first() {
        let byte = (*first == b'%').then(|| tail.get(..2).and_then(hex)).flatten().map(|value| value as u8);
        match byte.filter(|byte| !keep(*byte)) {
            Some(byte) => {
                out.push(byte);
                rest = &tail[2..];
            }
            None => {
                out.push(*first);
                rest = tail;
            }
        }
    }
    Some(out)
}

pub(crate) fn decode(text: &[u8]) -> Option<Vec<u8>> {
    decode_unless(text, |_| false)
}

/// Like many servers that keep an encoded slash, because it does not separate segments.
fn decode_segments(text: &[u8]) -> Option<Vec<u8>> {
    decode_unless(text, |byte| matches!(byte, b'/' | b'\\'))
}

/// `%u002e`, wide letters, and ASCII characters in more bytes than necessary (`%c0%ae`).
fn old_notations(text: &[u8]) -> Option<Vec<u8>> {
    let ascii = |value: u32| match value {
        0..=0x7F => Some(value as u8),
        0xFF01..=0xFF5E => Some((value - 0xFF01 + 0x21) as u8),
        _ => None,
    };
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some(first) = rest.first() {
        let (byte, used) = match *rest {
            [b'%', b'u' | b'U', a, b, c, d, ..] => (hex(&[a, b, c, d]).and_then(ascii), 6),
            [a @ 0xC0..=0xC1, b, ..] => (Some((a & 1) << 6 | b & 0x3F), 2),
            [0xE0, a @ 0x80..=0x81, b, ..] => (Some((a & 1) << 6 | b & 0x3F), 3),
            [0xEF, a @ 0xBC..=0xBD, b @ 0x80..=0xBF, ..] => {
                (ascii(0xF000 | u32::from(a & 0x3F) << 6 | u32::from(b & 0x3F)), 3)
            }
            _ => (None, 1),
        };
        out.push(byte.unwrap_or(*first));
        rest = &rest[if byte.is_some() { used } else { 1 }..];
    }
    Some(out)
}

fn plus(text: &[u8]) -> Option<Vec<u8>> {
    Some(text.iter().map(|byte| if *byte == b'+' { b' ' } else { *byte }).collect())
}

fn backslashes(path: &[u8]) -> Option<Vec<u8>> {
    Some(path.iter().map(|byte| if *byte == b'\\' { b'/' } else { *byte }).collect())
}

fn segments(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.split(|byte| *byte == b'/')
}

/// `/a;x=1/b` is `/a/b` for many application servers.
fn parameters(path: &[u8]) -> Option<Vec<u8>> {
    let cut = |segment| <[u8]>::split(segment, |byte| *byte == b';').next().unwrap_or_default();
    path.contains(&b';').then(|| segments(path).map(cut).collect::<Vec<_>>().join(&b'/'))
}

fn slashes(path: &[u8]) -> Option<Vec<u8>> {
    let mut out = path.to_vec();
    out.dedup_by(|one, other| *one == b'/' && *other == b'/');
    Some(out)
}

/// Removes `.` and follows `..`, never above the root.
fn dots(path: &[u8]) -> Option<Vec<u8>> {
    let mut out: Vec<&[u8]> = Vec::new();
    let mut is_directory = false;
    for segment in segments(path).skip(1) {
        is_directory = matches!(segment, b"." | b"..");
        match segment {
            b"." => {}
            b".." => drop(out.pop()),
            _ => out.push(segment),
        }
    }
    let mut text: Vec<u8> = out.iter().flat_map(|segment| [b"/", *segment].concat()).collect();
    if is_directory || text.is_empty() {
        text.push(b'/');
    }
    Some(text)
}

/// Windows ignores dots and spaces at the end of a name, and `::$DATA` names its content.
fn endings(path: &[u8]) -> Option<Vec<u8>> {
    let cut = |segment: &[u8]| {
        let mut name = segment;
        let stream = b"::$data";
        if let Some(place) = name.len().checked_sub(stream.len())
            && name[place..].eq_ignore_ascii_case(stream)
        {
            name = &name[..place];
        }
        name = name.trim_ascii_end();
        let length = name.iter().rposition(|byte| !matches!(byte, b'.' | b' ')).map_or(0, |place| place + 1);
        // Only dots: these are directories.
        if length == 0 { name.to_vec() } else { name[..length].to_vec() }
    };
    Some(segments(path).map(cut).collect::<Vec<_>>().join(&b'/'))
}

/// A server that decodes first takes what follows an encoded `?` for a query.
fn cut(path: &[u8]) -> Option<Vec<u8>> {
    path.iter().position(|byte| matches!(byte, b'?' | b'#')).map(|place| path[..place].to_vec())
}
