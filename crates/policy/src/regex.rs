//! Regular expressions of own rules.
//!
//! All expressions run together as one automaton. Each byte of a name costs one step in it. Its
//! states are computed when a name first needs them, and kept in a block of limited size. Computing
//! all of them in advance would need seconds and megabytes for a few dozen expressions.

use std::sync::{Mutex, TryLockError};

use regex_automata::hybrid::dfa::{Cache, DFA, OverlappingState};
use regex_automata::nfa::thompson;
use regex_automata::util::syntax;
use regex_automata::{Input, MatchKind};

use pacod_gate_wire::{MAX_NAME, Name};

/// Most expressions in one policy.
pub(crate) const MAX_REGEX: usize = 1024;
/// Longest expression in bytes.
const LONGEST: usize = 4096;
/// Largest description of all expressions together. This also limits the time for one byte.
const DESCRIPTION: usize = 1 << 20;
/// Computed states, for each thread that asks at the same time.
const STATES: usize = 1 << 20;
/// More threads than the DNS process has by default. Any others wait for one another.
const THREADS: usize = 8;

/// Which expressions match.
pub(crate) type Matches = [u64; MAX_REGEX / 64];

/// All expressions of a policy.
#[derive(Debug)]
pub(crate) struct Expressions {
    automaton: DFA,
    /// Each is created when it is first needed.
    states: [Mutex<Option<Cache>>; THREADS],
}

impl Expressions {
    /// Reads what [`compile`] has written: length (4), content, for each expression.
    pub(crate) fn read(mut bytes: &[u8], count: usize) -> Option<Expressions> {
        let mut patterns = Vec::new();
        while let Some((length, rest)) = bytes.split_first_chunk() {
            let (pattern, rest) = rest.split_at_checked(u32::from_le_bytes(*length) as usize)?;
            patterns.push(str::from_utf8(pattern).ok()?);
            bytes = rest;
        }
        if !bytes.is_empty() || patterns.len() != count || count > MAX_REGEX {
            return None;
        }
        Some(Expressions { automaton: build(&patterns).ok()?, states: Default::default() })
    }

    /// Finds all matching expressions. Allocates only while the block of states is still growing.
    pub(crate) fn matches(&self, name: &Name) -> Matches {
        let mut text = [0; MAX_NAME];
        let mut length = 0;
        for label in name.labels() {
            if length > 0 {
                text[length] = b'.';
                length += 1;
            }
            text[length..length + label.len()].copy_from_slice(label);
            length += label.len();
        }
        let mut free = self.states.iter().find_map(|states| match states.try_lock() {
            Ok(states) => Some(states),
            // The library may have stopped halfway: start again with an empty block.
            Err(TryLockError::Poisoned(states)) => {
                let mut states = states.into_inner();
                *states = None;
                Some(states)
            }
            Err(TryLockError::WouldBlock) => None,
        });
        let mut own = None;
        let states = free.as_deref_mut().unwrap_or(&mut own).get_or_insert_with(|| self.automaton.create_cache());

        let mut found = [0; MAX_REGEX / 64];
        let input = Input::new(&text[..length]);
        let mut state = OverlappingState::start();
        // An error is impossible: no byte makes this automaton stop, and it never gives up.
        while self.automaton.try_search_overlapping_fwd(states, &input, &mut state).is_ok() {
            let Some(here) = state.get_match() else { break };
            let number = here.pattern().as_usize();
            found[number / 64] |= 1 << (number % 64);
        }
        found
    }
}

/// Checks all expressions and writes them. An error holds the number of an expression and what is
/// wrong with it.
pub(crate) fn compile(patterns: &[String]) -> Result<Vec<u8>, (usize, String)> {
    let mut readable = Vec::with_capacity(patterns.len());
    let mut out = Vec::new();
    for (number, pattern) in patterns.iter().enumerate() {
        if pattern.len() > LONGEST {
            return Err((number, format!("it is longer than {LONGEST} bytes")));
        }
        let pattern = translate(pattern).map_err(|error| (number, error))?;
        // One after another first, so that an error names the expression that causes it.
        build(&[&pattern]).map_err(|error| (number, error))?;
        out.extend((pattern.len() as u32).to_le_bytes());
        out.extend(pattern.as_bytes());
        readable.push(pattern);
    }
    let all: Vec<&str> = readable.iter().map(String::as_str).collect();
    build(&all).map_err(|error| (patterns.len().saturating_sub(1), format!("all expressions together: {error}")))?;
    Ok(out)
}

fn build(patterns: &[&str]) -> Result<DFA, String> {
    DFA::builder()
        .configure(DFA::config().match_kind(MatchKind::All).cache_capacity(STATES))
        .syntax(syntax::Config::new().unicode(false).utf8(false).case_insensitive(true).nest_limit(50))
        .thompson(thompson::Config::new().utf8(false).nfa_size_limit(Some(DESCRIPTION)))
        .build_many(patterns)
        .map_err(|error| {
            // The library names only the layer that failed; the reason is in the error behind it.
            let mut text = error.to_string();
            let mut source = std::error::Error::source(&error);
            while let Some(error) = source {
                text = format!("{text}: {error}");
                source = error.source();
            }
            text
        })
}

/// Removes comments, `(?#...)`, and refuses with a clear message what an automaton cannot do.
fn translate(pattern: &str) -> Result<String, String> {
    let mut out = String::with_capacity(pattern.len());
    let mut rest = pattern;
    let mut in_class = false;
    while let Some(next) = rest.chars().next() {
        let mut used = next.len_utf8();
        if next == '\\' {
            let escaped = rest[used..].chars().next().ok_or("it ends with a backslash")?;
            if !in_class && matches!(escaped, '1'..='9') {
                return Err(format!("back-references such as \\{escaped} are not supported"));
            }
            used += escaped.len_utf8();
        } else if in_class {
            in_class = next != ']';
        } else if next == '[' {
            // In "[]a]" and "[^]a]", the first bracket is a member and not the end.
            let head = if rest.starts_with("[^]") {
                3
            } else if rest.starts_with("[]") {
                2
            } else {
                0
            };
            if head > 0 {
                out.push_str(&rest[..head - 1]);
                out.push_str("\\]");
                rest = &rest[head..];
                in_class = true;
                continue;
            }
            in_class = true;
        } else if rest.starts_with("(?#") {
            let end = rest.find(')').ok_or("a comment has no end")?;
            rest = &rest[end + 1..];
            continue;
        } else if next == '{' && rest[1..].trim_start().starts_with(['~', '+', '-', '#', '<']) {
            return Err("approximate matching, such as {~1}, is not supported".into());
        }
        // A class such as [[:alpha:]] has an inner end that is not the end of the brackets.
        if in_class
            && rest.starts_with("[:")
            && let Some(end) = rest.find(":]")
        {
            used = end + 2;
        }
        out.push_str(&rest[..used]);
        rest = &rest[used..];
    }
    Ok(out)
}
