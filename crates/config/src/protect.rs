use std::collections::HashMap;

use pacod_gate_wire::Name;

use crate::text::pattern;
use crate::{Config, Problem};

/// Where the systems that pacod-gate is packaged for get their updates.
const SYSTEM: [&str; 6] = [
    "deb.debian.org",
    "security.debian.org",
    "archive.ubuntu.com",
    "ports.ubuntu.com",
    "security.ubuntu.com",
    "dl-cdn.alpinelinux.org",
];

/// Names that no list can block, because a wrong list could otherwise prevent its own correction.
/// Own rules still can.
#[derive(Clone, Debug, Default)]
pub struct Protected {
    /// Protected names, and whether all names below are protected too.
    names: HashMap<Name, bool>,
    /// Their parent domains.
    above: HashMap<Name, ()>,
}

impl Protected {
    fn add(&mut self, name: Name, below: bool) {
        *self.names.entry(name).or_default() |= below;
        for suffix in name.suffixes().skip(1) {
            if let Ok((above, _)) = Name::parse(suffix, 0) {
                self.above.insert(above, ());
            }
        }
    }

    /// Whether an entry of a list would block a protected name.
    pub fn conflicts(&self, name: &Name, subdomains: bool) -> bool {
        if self.names.contains_key(name) || (subdomains && self.above.contains_key(name)) {
            return true;
        }
        self.names.iter().any(|(own, below)| *below && name.is_within(own))
    }
}

impl Config {
    /// The names that lists cannot block.
    pub fn protected(&self) -> Result<Protected, Problem> {
        let mut protected = Protected::default();
        let system = SYSTEM.iter().filter_map(|text| Name::from_text(text).ok());
        let providers = self.list.iter().filter_map(|list| Name::from_text(host(&list.url)?).ok());
        system.chain(providers).for_each(|name| protected.add(name, false));
        for text in &self.updates.protected {
            let (name, below) = pattern(text).map_err(|what| Problem::new("updates.protected", what))?;
            protected.add(name, below);
        }
        Ok(protected)
    }
}

/// The host in an address such as `https://host:443/path`.
fn host(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    let host = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    Some(host.split_once(':').map_or(host, |(host, _)| host))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_that_would_block_a_protected_name() {
        let mut protected = Protected::default();
        let name = |text| Name::from_text(text).expect("valid");
        protected.add(name("lists.example.com"), false);
        protected.add(name("own.example"), true);
        for (text, subdomains, expected) in [
            ("lists.example.com", false, true),
            ("example.com", true, true),
            ("example.com", false, false),
            ("com", true, true),
            ("ads.example.com", true, false),
            ("ads.lists.example.com", true, false),
            ("a.own.example", false, true),
        ] {
            assert_eq!(protected.conflicts(&name(text), subdomains), expected, "{text}");
        }
        assert_eq!(host("https://a.example:8443/x"), Some("a.example"));
        assert_eq!(host("https://a.example?x"), Some("a.example"));
    }
}
