//! List parsers.
//!
//! Three kinds of lines are understood:
//! - `0.0.0.0 ads.example.com`: hosts format, this name only
//! - `ads.example.com`: plain domain, this name only
//! - `||ads.example.com^`: ABP domain rule, this name and all names below it
//!
//! Everything else is counted and shown, never guessed. A block list can only block: exceptions and
//! lines that lead a name to another address are ignored.
#![forbid(unsafe_code)]

use std::io::{self, BufRead, Read};
use std::net::IpAddr;

use pacod_gate_wire::Name;

/// Longest line that is read. A longer one is counted as [`Reason::TooLong`].
pub const MAX_LINE: usize = 4096;
/// Examples kept for each reason.
const EXAMPLES: usize = 5;
/// Longest example, in characters.
const EXAMPLE: usize = 80;

/// A name from a list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The name.
    pub name: Name,
    /// All names below it are meant as well.
    pub subdomains: bool,
}

/// Why a line was ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Reason {
    /// `@@…`: a list must not allow a name.
    Exception,
    /// An address other than 0.0.0.0 or this device, or `$dnsrewrite`: a list must not redirect a name.
    Rewrite,
    /// A rule with options after `$`.
    Options,
    /// `##`, `#@#`, `#?#`: hides elements of a web page.
    Cosmetic,
    /// `/…/`: a regular expression.
    Regex,
    /// `*` in a name.
    Wildcard,
    /// A rule for addresses, URLs or parts of names.
    Pattern,
    /// Not a domain name.
    NotADomain,
    /// Longer than [`MAX_LINE`].
    TooLong,
}

impl Reason {
    /// All reasons.
    pub const ALL: [Reason; 9] = [
        Reason::Exception,
        Reason::Rewrite,
        Reason::Options,
        Reason::Cosmetic,
        Reason::Regex,
        Reason::Wildcard,
        Reason::Pattern,
        Reason::NotADomain,
        Reason::TooLong,
    ];
}

/// Ignored lines with one reason.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ignored {
    /// How many there are.
    pub count: u64,
    /// Line number and beginning of the first ones. Control characters are replaced.
    pub examples: Vec<(u64, String)>,
}

/// What a list contained.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Number of lines.
    pub lines: u64,
    /// Number of names, repeated ones included.
    pub entries: u64,
    ignored: [Ignored; Reason::ALL.len()],
}

impl Report {
    /// The lines ignored for this reason.
    pub fn ignored(&self, reason: Reason) -> &Ignored {
        &self.ignored[reason as usize]
    }

    /// All ignored lines.
    pub fn ignored_lines(&self) -> u64 {
        self.ignored.iter().map(|ignored| ignored.count).sum()
    }

    fn ignore(&mut self, reason: Reason, line: &[u8]) {
        let ignored = &mut self.ignored[reason as usize];
        ignored.count += 1;
        if ignored.examples.len() < EXAMPLES {
            // Four bytes are the longest character.
            let start = String::from_utf8_lossy(&line[..line.len().min(EXAMPLE * 4)]);
            let shown = |c: char| if c.is_ascii_graphic() || c == ' ' || c.is_alphanumeric() { c } else { '\u{fffd}' };
            ignored.examples.push((self.lines, start.chars().take(EXAMPLE).map(shown).collect()));
        }
    }
}

/// Reads a list of at most `limit` bytes and calls `found` for each name.
///
/// A longer list is an error: a part of a list must not replace the last good copy.
pub fn parse(reader: impl BufRead, limit: u64, mut found: impl FnMut(Entry)) -> io::Result<Report> {
    let mut reader = reader.take(limit.saturating_add(1));
    let mut report = Report::default();
    let mut line = Vec::with_capacity(MAX_LINE + 2);
    loop {
        line.clear();
        // The end of the line is read with it, so a line of the permitted length has up to two more bytes.
        let length = reader.by_ref().take(MAX_LINE as u64 + 2).read_until(b'\n', &mut line)?;
        if reader.limit() == 0 {
            return Err(io::Error::new(io::ErrorKind::FileTooLarge, format!("the list has more than {limit} bytes")));
        }
        if length == 0 {
            return Ok(report);
        }
        report.lines += 1;
        let complete = line.ends_with(b"\n") || length < MAX_LINE + 2;
        if !complete {
            reader.skip_until(b'\n')?;
        }
        let start = if report.lines == 1 { line.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&line) } else { &line };
        let text = start.trim_ascii();
        if !complete || text.len() > MAX_LINE {
            report.ignore(Reason::TooLong, text);
            continue;
        }
        let mut count = 0;
        let result = read_line(text, |entry| {
            count += 1;
            found(entry);
        });
        report.entries += count;
        if let Err(reason) = result {
            report.ignore(reason, text);
        }
    }
}

fn read_line(line: &[u8], mut found: impl FnMut(Entry)) -> Result<(), Reason> {
    let is_comment = line.is_empty()
        || line.starts_with(b"!")
        || line.starts_with(b"#")
        || (line.starts_with(b"[") && line.ends_with(b"]"));
    if is_comment {
        return Ok(());
    }
    let text = str::from_utf8(line).map_err(|_| Reason::NotADomain)?;
    if text.starts_with("@@") {
        return Err(Reason::Exception);
    }
    if ["##", "#@#", "#?#", "#$#", "#%#"].iter().any(|mark| text.contains(mark)) {
        return Err(Reason::Cosmetic);
    }
    if text.starts_with('/') {
        return Err(Reason::Regex);
    }
    if text.contains("$dnsrewrite") || text.contains(",dnsrewrite") {
        return Err(Reason::Rewrite);
    }
    if text.contains('$') {
        return Err(Reason::Options);
    }
    if let Some(rule) = text.strip_prefix("||") {
        let name = rule.strip_suffix('^').ok_or(Reason::Pattern)?;
        found(Entry { name: domain(name)?, subdomains: true });
        return Ok(());
    }

    let text = text.split_once('#').map_or(text, |(before, _comment)| before);
    let mut words = text.split_ascii_whitespace();
    let Some(first) = words.next() else { return Ok(()) };
    let Ok(address) = first.parse::<IpAddr>() else {
        let name = domain(first)?;
        if words.next().is_some() {
            return Err(Reason::Pattern);
        }
        return add(name, &mut found);
    };
    if !address.is_unspecified() && !address.is_loopback() {
        let own = |word| matches!(word, "broadcasthost" | "localhost") || word.starts_with("ip6-");
        return if words.all(own) { Ok(()) } else { Err(Reason::Rewrite) };
    }
    let mut result = Ok(());
    for word in words {
        // The names that the hosts file of every system contains.
        if matches!(word, "localhost" | "localhost.localdomain" | "local" | "0.0.0.0") || word.starts_with("ip6-") {
            continue;
        }
        if let Err(reason) = domain(word).and_then(|name| add(name, &mut found)) {
            result = Err(reason);
        }
    }
    result
}

/// Outside of ABP rules, a name without a dot is a typing error or a device, not a domain.
fn add(name: Name, found: &mut impl FnMut(Entry)) -> Result<(), Reason> {
    if name.labels().count() < 2 {
        return Err(Reason::NotADomain);
    }
    found(Entry { name, subdomains: false });
    Ok(())
}

fn domain(text: &str) -> Result<Name, Reason> {
    if text.contains('*') {
        return Err(Reason::Wildcard);
    }
    if text.contains(['|', '^', '/', ':', '=', '?']) {
        return Err(Reason::Pattern);
    }
    let permitted = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.');
    let last = text.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    // An address such as 192.0.2.1 would also be a valid name.
    if !text.bytes().all(permitted) || last.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Reason::NotADomain);
    }
    Name::from_text(text).map_err(|_| Reason::NotADomain)
}
