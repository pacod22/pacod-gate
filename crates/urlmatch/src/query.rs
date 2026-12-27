//! Conditions about parameters in a query.
//!
//! Servers differ here too: `;` can separate parameters, and of two with the same name some take the
//! first, some the last and some both.

use crate::Match;
use crate::forms;
use crate::pattern::Glob;

/// Most parameters in a query.
const MAX_PARAMETERS: usize = 512;

/// A condition: this parameter is there and has a value of this form.
#[derive(Debug)]
pub(crate) struct Parameter {
    name: Vec<u8>,
    value: Glob,
}

impl Parameter {
    pub(crate) fn new(text: &str) -> Result<Parameter, String> {
        let (name, value) = text.split_once('=').unwrap_or((text, "*"));
        if name.is_empty() || name.contains(['*', ';', '%', '+', '?', '#']) || text.contains('&') {
            return Err(format!("\"{}\" is not a parameter such as name=value", text.escape_debug()));
        }
        Ok(Parameter { name: name.into(), value: Glob::new(value)? })
    }
}

#[derive(Debug)]
struct Pair {
    names: Vec<Vec<u8>>,
    values: Vec<Vec<u8>>,
}

/// Every meaning of a query.
#[derive(Debug)]
pub(crate) struct Meanings {
    /// Separated in the usual way, and also at `;` and after decoding if that makes a difference.
    lists: Vec<Vec<Pair>>,
}

impl Meanings {
    /// `None` if there are too many.
    pub(crate) fn new(query: &[u8]) -> Option<Meanings> {
        let mut lists = Vec::new();
        let decoded = forms::decode(query).filter(|text| count(text) != count(query));
        for text in [Some(query), decoded.as_deref()].into_iter().flatten() {
            lists.push(pairs(text, |byte| *byte == b'&')?);
            if text.contains(&b';') {
                lists.push(pairs(text, |byte| matches!(byte, b'&' | b';'))?);
            }
        }
        Some(Meanings { lists })
    }

    pub(crate) fn matches(&self, wanted: &Parameter) -> Match {
        Match::all(self.lists.iter().map(|list| {
            // Parameters with another name say nothing; of the others, each one could count.
            let mut result = None;
            for pair in list {
                let name = Match::all(pair.names.iter().map(|name| same(name, &wanted.name)));
                if name == Match::No {
                    continue;
                }
                let value = Match::all(pair.values.iter().map(|value| wanted.value.matches(value)));
                // Perhaps it is another parameter, and then it changes nothing.
                let this = if name == Match::Possible && value == Match::Sure { Match::Possible } else { value };
                result = Some(match result {
                    None => this,
                    Some(before) if before == this => this,
                    Some(_) => Match::Possible,
                });
            }
            result.unwrap_or(Match::No)
        }))
    }
}

/// How many signs a query has that separate something.
fn count(query: &[u8]) -> usize {
    query.iter().filter(|byte| matches!(byte, b'&' | b';' | b'=')).count()
}

fn pairs(query: &[u8], separates: impl Fn(&u8) -> bool) -> Option<Vec<Pair>> {
    let mut out = Vec::new();
    for part in query.split(separates).filter(|part| !part.is_empty()) {
        if out.len() == MAX_PARAMETERS {
            return None;
        }
        let place = part.iter().position(|byte| *byte == b'=').unwrap_or(part.len());
        let value = part.get(place + 1..).unwrap_or_default();
        out.push(Pair { names: forms::of_value(&part[..place])?, values: forms::of_value(value)? });
    }
    Some(out)
}

/// Some languages turn ` a.b[]` into `a_b`.
fn same(name: &[u8], wanted: &[u8]) -> Match {
    let plain = |name: &[u8]| {
        let name = name.trim_ascii_start();
        let end = name.iter().skip(1).position(|byte| *byte == b'[').map_or(name.len(), |place| place + 1);
        let sign = |byte: &u8| if matches!(byte, b'.' | b' ' | b'[') { b'_' } else { byte.to_ascii_lowercase() };
        name[..end].iter().map(sign).collect::<Vec<u8>>()
    };
    Match::letters(name == wanted, || plain(name) == plain(wanted))
}
