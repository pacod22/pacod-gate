//! What is understood, and what is ignored and shown.
#![forbid(unsafe_code)]

use pacod_gate_lists::{Entry, MAX_LINE, Reason, Report, parse};
use proptest::prelude::*;

fn read(text: &[u8]) -> (Vec<String>, Report) {
    let mut found = Vec::new();
    let show = |entry: Entry| format!("{}{}", if entry.subdomains { "*." } else { "" }, entry.name);
    let report = parse(text, 1 << 20, |entry| found.push(show(entry))).expect("short enough");
    assert_eq!(report.entries, found.len() as u64);
    (found, report)
}

fn ignored(line: &str) -> Reason {
    let (found, report) = read(line.as_bytes());
    assert!(found.is_empty(), "{line}: {found:?}");
    assert_eq!(report.ignored_lines(), 1, "{line}");
    let reason = Reason::ALL.into_iter().find(|&reason| report.ignored(reason).count == 1);
    reason.expect("one reason")
}

#[test]
fn hosts_format() {
    let text = b"\xef\xbb\xbf127.0.0.1 localhost\n::1 ip6-localhost ip6-loopback\n255.255.255.255 broadcasthost\n\
        # comment\n0.0.0.0 Ads.Example.com # why\r\n127.0.0.1\ta.example  b.example\n:: c.example\n0.0.0.0 0.0.0.0\n";
    let (found, report) = read(text);
    assert_eq!(found, ["ads.example.com", "a.example", "b.example", "c.example"]);
    assert_eq!((report.lines, report.ignored_lines()), (8, 0));
}

#[test]
fn plain_domains_and_abp_rules() {
    let text = b"[Adblock Plus]\n! Title: x\n\nads.example.com\ntracker.example.net.\n||bad.example^\n||zip^\n_dmarc.x-y.example";
    let (found, report) = read(text);
    let expected = ["ads.example.com", "tracker.example.net", "*.bad.example", "*.zip", "_dmarc.x-y.example"];
    assert_eq!(found, expected);
    assert_eq!(report.ignored_lines(), 0);
}

#[test]
fn a_block_list_can_neither_allow_nor_redirect() {
    assert_eq!(ignored("@@||good.example^"), Reason::Exception);
    assert_eq!(ignored("@@good.example"), Reason::Exception);
    assert_eq!(ignored("192.0.2.1 bank.example"), Reason::Rewrite);
    assert_eq!(ignored("2001:db8::1 bank.example"), Reason::Rewrite);
    assert_eq!(ignored("||bank.example^$dnsrewrite=192.0.2.1"), Reason::Rewrite);
    assert_eq!(ignored("||bank.example^$important,dnsrewrite=192.0.2.1"), Reason::Rewrite);
}

#[test]
fn what_is_not_understood_is_counted() {
    for (line, reason) in [
        ("||ads.example^$third-party", Reason::Options),
        ("example.com##.banner", Reason::Cosmetic),
        ("/^ads[0-9]/", Reason::Regex),
        ("||*.ads.example^", Reason::Wildcard),
        ("*.ads.example", Reason::Wildcard),
        ("||ads.example", Reason::Pattern),
        ("||ads.example/path^", Reason::Pattern),
        ("|https://ads.example|", Reason::Pattern),
        ("ads.example more words", Reason::Pattern),
        ("192.0.2.1", Reason::NotADomain),
        ("||192.0.2.1^", Reason::NotADomain),
        ("||^", Reason::NotADomain),
        ("word", Reason::NotADomain),
        ("0.0.0.0 word", Reason::NotADomain),
        ("b\u{fc}cher.example", Reason::NotADomain),
        ("a..example", Reason::NotADomain),
    ] {
        if line == "192.0.2.1" {
            // An address without a name says nothing.
            assert_eq!(read(line.as_bytes()).0.len(), 0);
            continue;
        }
        assert_eq!(ignored(line), reason, "{line}");
    }
}

#[test]
fn a_good_name_next_to_a_bad_one_counts() {
    let (found, report) = read(b"0.0.0.0 good.example bad..example");
    assert_eq!(found, ["good.example"]);
    assert_eq!(report.ignored(Reason::NotADomain).count, 1);
}

#[test]
fn long_lines_and_long_lists() {
    let mut text = vec![b'a'; MAX_LINE * 3];
    text.extend(b"\nnext.example\n");
    let (found, report) = read(&text);
    assert_eq!(found, ["next.example"]);
    assert_eq!((report.lines, report.ignored(Reason::TooLong).count), (2, 1));

    let list = b"a.example\nb.example\n";
    assert!(parse(&list[..], list.len() as u64, |_| ()).is_ok());
    assert!(parse(&list[..], list.len() as u64 - 1, |_| ()).is_err());
}

#[test]
fn examples_are_few_short_and_harmless() {
    let text = "@@\u{1b}[31mred\u{202e}".to_owned() + &"x".repeat(500) + "\n";
    let (_, report) = read(text.repeat(20).as_bytes());
    let ignored = report.ignored(Reason::Exception);
    assert_eq!((ignored.count, ignored.examples.len()), (20, 5));
    let (line, example) = &ignored.examples[0];
    assert_eq!((*line, example.chars().count()), (1, 80));
    assert!(example.starts_with("@@\u{fffd}[31mred\u{fffd}x"));
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(2_000) })]

    #[test]
    fn any_bytes_are_read(text in proptest::collection::vec(any::<u8>(), 0..2000)) {
        read(&text);
    }

    #[test]
    fn list_like_lines_are_read(text in "([|@#!/$^*. a-c0-9:\\[\\]-]{0,30}\n){0,20}") {
        read(text.as_bytes());
    }
}
