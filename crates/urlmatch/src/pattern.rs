//! Patterns and regular expressions for paths.

use std::sync::Mutex;

use regex_automata::hybrid::dfa::{Cache, DFA};
use regex_automata::nfa::thompson;
use regex_automata::util::syntax;
use regex_automata::{Anchored, Input};

use crate::Match;

/// Longest pattern or expression in bytes.
const LONGEST: usize = 512;
/// Most `*` in a pattern: each can make the search start again.
const STARS: usize = 8;
/// Largest description of an expression.
const DESCRIPTION: usize = 256 << 10;
/// Memory for computed states of one expression.
const STATES: usize = 256 << 10;

/// Finds out whether all items fit, where some patterns stand for any number of items. The search
/// goes back only to the last of them, which is always enough.
fn fits<P, T>(patterns: &[P], items: &[T], is_star: impl Fn(&P) -> bool, fit: impl Fn(&P, &T) -> bool) -> bool {
    let (mut pattern, mut item) = (0, 0);
    let mut back = None;
    while item < items.len() {
        match patterns.get(pattern) {
            Some(this) if is_star(this) => {
                back = Some((pattern + 1, item));
                pattern += 1;
            }
            Some(this) if fit(this, &items[item]) => {
                pattern += 1;
                item += 1;
            }
            _ => {
                let Some((after, from)) = back else { return false };
                back = Some((after, from + 1));
                (pattern, item) = (after, from + 1);
            }
        }
    }
    patterns[pattern..].iter().all(is_star)
}

/// A text with `*` for any number of characters.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Glob(Vec<u8>);

impl Glob {
    /// Reads a pattern. It may be written as in an address bar, with `%20` for a space.
    pub(crate) fn new(text: &str) -> Result<Glob, String> {
        if text.len() > LONGEST {
            return Err(format!("\"{}…\" is longer than {LONGEST} bytes", text.chars().take(20).collect::<String>()));
        }
        if text.matches('*').count() > STARS {
            return Err(format!("\"{text}\" has more than {STARS} stars"));
        }
        let mut out = Vec::with_capacity(text.len());
        let mut rest = text.as_bytes();
        while let Some((first, tail)) = rest.split_first() {
            let digits = tail.get(..2).and_then(|digits| str::from_utf8(digits).ok());
            let byte = digits.filter(|_| *first == b'%').and_then(|digits| u8::from_str_radix(digits, 16).ok());
            // These would be something else than the character: a separator or a star.
            if byte.is_some_and(|byte| matches!(byte, b'/' | b'*' | b'\\')) {
                return Err(format!("\"{text}\" contains an encoded /, \\ or *, which cannot be matched"));
            }
            out.push(byte.unwrap_or(*first));
            rest = if byte.is_some() { &tail[2..] } else { tail };
        }
        if out.iter().any(u8::is_ascii_control) {
            return Err(format!("\"{}\" contains control characters", text.escape_debug()));
        }
        Ok(Glob(out))
    }

    pub(crate) fn matches(&self, text: &[u8]) -> Match {
        let fits = |fit: fn(&u8, &u8) -> bool| fits(&self.0, text, |byte| *byte == b'*', fit);
        Match::letters(fits(|one, other| one == other), || fits(u8::eq_ignore_ascii_case))
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Segment {
    Any,
    One(Glob),
}

/// A pattern for a path.
#[derive(Debug)]
pub(crate) struct Path(Vec<Segment>);

/// The segments of a path. A slash at the end makes no difference.
fn split(path: &[u8]) -> Vec<&[u8]> {
    let path = path.strip_prefix(b"/").unwrap_or(path);
    let path = path.strip_suffix(b"/").unwrap_or(path);
    if path.is_empty() { Vec::new() } else { path.split(|byte| *byte == b'/').collect() }
}

impl Path {
    pub(crate) fn new(text: &str) -> Result<Path, String> {
        let wrong = |what: &str| Err(format!("the path \"{}\" {what}", text.escape_debug()));
        if !text.starts_with('/') {
            return wrong("does not begin with /");
        }
        if let Some(sign) = ['?', '#', ';', '\\'].into_iter().find(|sign| text.contains(*sign)) {
            return wrong(&format!("contains {sign}, which does not belong to a path"));
        }
        // Over the whole path, not for each segment.
        Glob::new(text)?;
        let mut segments = Vec::new();
        for segment in split(text.as_bytes()) {
            segments.push(match segment {
                b"" | b"." | b".." => return wrong("contains an empty segment, . or .."),
                b"**" => Segment::Any,
                _ => {
                    let segment = str::from_utf8(segment).map_err(|error| error.to_string())?;
                    if segment.contains("**") {
                        return wrong("contains ** together with other characters in one segment");
                    }
                    Segment::One(Glob::new(segment)?)
                }
            });
        }
        Ok(Path(segments))
    }

    pub(crate) fn matches(&self, path: &[u8]) -> Match {
        let path: Vec<(&[u8], Vec<Match>)> =
            split(path).into_iter().map(|segment| (segment, self.each(segment))).collect();
        let numbers: Vec<usize> = (0..self.0.len()).collect();
        let fits = |least: Match| {
            fits(&numbers, &path, |number| self.0[*number] == Segment::Any, |number, (_, each)| each[*number] >= least)
        };
        Match::letters(fits(Match::Sure), || fits(Match::Possible))
    }

    /// How one segment matches each part of the pattern.
    fn each(&self, segment: &[u8]) -> Vec<Match> {
        let one = |part: &Segment| match part {
            Segment::Any => Match::Sure,
            Segment::One(glob) => glob.matches(segment),
        };
        self.0.iter().map(one).collect()
    }
}

/// A regular expression that can be anywhere in a path.
#[derive(Debug)]
pub(crate) struct Expression {
    exact: Automaton,
    folded: Automaton,
}

#[derive(Debug)]
struct Automaton {
    automaton: DFA,
    states: Mutex<Option<Cache>>,
}

impl Expression {
    pub(crate) fn new(text: &str) -> Result<Expression, String> {
        if text.len() > LONGEST {
            return Err(format!("the regular expression is longer than {LONGEST} bytes"));
        }
        Ok(Expression { exact: Automaton::new(text, false)?, folded: Automaton::new(text, true)? })
    }

    pub(crate) fn matches(&self, path: &[u8]) -> Match {
        // Not only if the exact one fails: with [^a-z] the exact one can match where the other does not.
        match (self.exact.finds(path), self.folded.finds(path)) {
            (true, true) => Match::Sure,
            (false, false) => Match::No,
            _ => Match::Possible,
        }
    }
}

impl Automaton {
    fn new(text: &str, case_insensitive: bool) -> Result<Automaton, String> {
        let automaton = DFA::builder()
            .configure(DFA::config().cache_capacity(STATES))
            .syntax(syntax::Config::new().unicode(false).utf8(false).case_insensitive(case_insensitive).nest_limit(50))
            .thompson(thompson::Config::new().utf8(false).nfa_size_limit(Some(DESCRIPTION)))
            .build(text)
            .map_err(|error| {
                let reason = std::error::Error::source(&error).map(|error| format!(": {error}")).unwrap_or_default();
                format!("the regular expression cannot be used: {error}{reason}")
            })?;
        Ok(Automaton { automaton, states: Mutex::default() })
    }

    fn finds(&self, path: &[u8]) -> bool {
        let mut states = self.states.lock().unwrap_or_else(|poisoned| {
            // The library may have stopped halfway.
            let mut states = poisoned.into_inner();
            *states = None;
            self.states.clear_poison();
            states
        });
        let states = states.get_or_insert_with(|| self.automaton.create_cache());
        let input = Input::new(path).anchored(Anchored::No).earliest(true);
        // An error is impossible: no byte makes this automaton stop, and it never gives up.
        self.automaton.try_search_fwd(states, &input).is_ok_and(|found| found.is_some())
    }
}
