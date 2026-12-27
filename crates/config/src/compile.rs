use pacod_gate_policy::{
    Action, BlockAnswer, CompileError, Compiler, Group, MAX_LISTS, RecordData, Rule, SafeSearch, Target, Types, Zone,
};

use pacod_gate_qlog::Level;
use pacod_gate_resolver::checked::Checks;
use pacod_gate_resolver::dnssec;
use pacod_gate_resolver::endpoint::Endpoint;
use pacod_gate_resolver::upstream::MIXED;
use pacod_gate_wire::Name;

use crate::text::{addresses, block_answer, mac, name, pattern, query_type, server};
use crate::{Config, Fixed, Network, Problem};

/// What the DNS process needs besides the policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Upstream servers in order of preference.
    pub upstream: Vec<Endpoint>,
    /// How the answers of these servers are checked.
    pub checks: Checks,
    /// Who may ask; empty for all private networks.
    pub clients: Vec<Network>,
    /// The name of the encrypted servers, if clients shall be told about them.
    pub announce: Option<Name>,
    /// Names that may lead to private addresses.
    pub private_names: Vec<Name>,
    /// Networks whose addresses are refused.
    pub block_networks: Vec<Network>,
    /// How much of each query is noted.
    pub log: Level,
}

type Mask = [u64; 4];

impl Config {
    /// The upstream servers and the networks that may ask.
    pub fn settings(&self) -> Result<Settings, Problem> {
        if self.server.listen.is_empty() {
            return Err(Problem::new("server.listen", "at least one address is needed"));
        }
        if !(1..=1024).contains(&self.server.cache_mb) {
            return Err(Problem::new("server.cache_mb", "it must be between 1 and 1024"));
        }
        if self.server.workers > 64 {
            return Err(Problem::new("server.workers", "it must be at most 64"));
        }
        if self.upstream.is_empty() {
            return Err(Problem::new("upstream", "at least one server is needed"));
        }
        let mut upstream = Vec::new();
        for (number, entry) in (1..).zip(&self.upstream) {
            upstream.push(entry.endpoint().map_err(|what| Problem::new(format!("upstream {number}"), what))?);
        }
        if upstream.iter().any(Endpoint::encrypted) && !upstream.iter().all(Endpoint::encrypted) {
            // Never a silent fallback to queries that everybody can read.
            return Err(Problem::new("upstream", MIXED));
        }
        let clients =
            self.server.clients.iter().map(|text| text.parse().map_err(|what| Problem::new("server.clients", what)));
        let log = Level::parse(&self.log.level).ok_or_else(|| {
            Problem::new("log.level", "it must be full, no-domains, no-clients, anonymous, counters or off")
        })?;
        if !(1..=3650).contains(&self.log.days) {
            return Err(Problem::new("log.days", "it must be between 1 and 3650"));
        }
        if self.devices.days > 3650 {
            return Err(Problem::new("devices.days", "it must be between 0 and 3650"));
        }
        if !(16..=1 << 20).contains(&self.log.max_mb) {
            return Err(Problem::new("log.max_mb", "it must be between 16 and 1048576"));
        }
        dnssec::are_anchors(&self.server.trust_anchors).map_err(|what| Problem::new("server.trust_anchors", what))?;
        let time_server = |text: &String| name(text).map_err(|what| Problem::new("server.time_servers", what));
        let checks = Checks {
            dnssec: self.server.dnssec,
            anchors: self.server.trust_anchors.clone(),
            time_servers: self.server.time_servers.iter().map(time_server).collect::<Result<_, _>>()?,
        };
        let announce = self.encrypted()?;
        if let Some(oidc) = &self.oidc {
            oidc.check().map_err(|(place, what)| Problem::new(format!("oidc.{place}"), what))?;
        }
        if self.server.api_names.len() > 16 {
            return Err(Problem::new("server.api_names", "at most 16 names are possible"));
        }
        for text in &self.server.api_names {
            // Compared with what browsers send, so in the same form.
            let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-".contains(&byte);
            if name(text).is_err() || text.is_empty() || text.ends_with('.') || !text.bytes().all(plain) {
                return Err(Problem::new("server.api_names", "a name has small letters, digits, - and . only"));
            }
        }
        let protection = &self.protection;
        // They are compared one by one for each answer.
        for (place, count) in [
            ("protection.private_names", protection.private_names.len()),
            ("protection.block_networks", protection.block_networks.len()),
        ] {
            if count > 256 {
                return Err(Problem::new(place, "at most 256 entries are possible"));
            }
        }
        let private = |text: &String| name(text).map_err(|what| Problem::new("protection.private_names", what));
        let network = |text: &String| text.parse().map_err(|what| Problem::new("protection.block_networks", what));
        Ok(Settings {
            upstream,
            checks,
            clients: clients.collect::<Result<_, _>>()?,
            announce,
            private_names: protection.private_names.iter().map(private).collect::<Result<_, _>>()?,
            block_networks: protection.block_networks.iter().map(network).collect::<Result<_, _>>()?,
            log,
        })
    }

    /// For how many days the overview of devices keeps them. `None`: there is none, because nobody wants
    /// it, or because the query log must not contain clients.
    pub fn device_days(&self) -> Option<u32> {
        let shown = matches!(Level::parse(&self.log.level), Some(Level::Full | Level::NoDomains));
        Some(self.devices.days).filter(|days| shown && *days > 0)
    }

    /// Checks the names that are never suspicious.
    pub(crate) fn detection(&self) -> Result<(), Problem> {
        if self.detection.ignore.len() > 256 {
            return Err(Problem::new("detection.ignore", "at most 256 entries are possible"));
        }
        let wrong = |what| Problem::new("detection.ignore", what);
        self.detection.ignore.iter().try_for_each(|text| name(text).map(drop).map_err(wrong))
    }

    /// Checks the encrypted servers and returns the name to announce.
    fn encrypted(&self) -> Result<Option<Name>, Problem> {
        let encrypted = &self.encrypted;
        // All of them use TCP except DNS over QUIC. DNS without encryption uses both.
        let tcp = [
            ("server.listen", &self.server.listen),
            ("server.api", &self.server.api),
            ("encrypted.tls", &encrypted.tls),
            ("encrypted.https", &encrypted.https),
        ];
        let udp = [("server.listen", &self.server.listen), ("encrypted.quic", &encrypted.quic)];
        for lists in [&tcp[..], &udp] {
            for (number, (place, addresses)) in lists.iter().enumerate() {
                for (other, others) in &lists[..number] {
                    if addresses.iter().any(|address| others.iter().any(|other| overlap(*address, *other))) {
                        let what = format!("an address with this port is already used by {other}");
                        return Err(Problem::new(*place, what));
                    }
                }
            }
        }
        let own = encrypted.name.as_ref().map(|text| name(text)).transpose();
        let own = own.map_err(|what| Problem::new("encrypted.name", what))?;
        if encrypted.is_used() && encrypted.announce && own.is_none() {
            let what = "the name in the certificate is needed, or announce = false";
            return Err(Problem::new("encrypted.name", what));
        }
        Ok(own.filter(|_| encrypted.is_used() && encrypted.announce))
    }

    /// Everything of the policy except the names on the lists. List number `n` is `self.list[n]`.
    pub fn compiler(&self) -> Result<Compiler, Problem> {
        for (number, list) in (1..).zip(&self.list) {
            let wrong = |what| Problem::new(format!("list {number}"), what);
            if !is_label(&list.name) {
                return Err(wrong("its name must consist of 1 to 40 of the characters a-z, 0-9, - and _"));
            }
            if self.list.iter().filter(|other| other.name == list.name).count() > 1 {
                return Err(wrong("another list has the same name"));
            }
            if !list.url.strip_prefix("https://").is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/')) {
                return Err(wrong("its address must start with https://"));
            }
            action(&list.action).map_err(wrong)?;
        }
        if self.list.len() > MAX_LISTS {
            return Err(Problem::new("list", "at most 64 lists are possible"));
        }
        let mut compiler = self.groups()?;
        self.rules(&mut compiler)?;
        self.local(&mut compiler)?;
        // Last, so that the numbers of own redirections are those of the configuration.
        self.safe_search(&mut compiler)?;
        Ok(compiler)
    }

    /// Things that work but are probably not meant.
    pub fn warnings(&self) -> Vec<Problem> {
        let mut warnings = Vec::new();
        if let Ok(Some(own)) = self.encrypted() {
            let address =
                |record: &crate::Record| matches!(&*record.rtype, "A" | "AAAA") && name(&record.name) == Ok(own);
            if !self.record.iter().any(address) {
                let what = format!("clients find the encrypted servers only if {own} has an address; add a [[record]]");
                warnings.push(Problem::new("encrypted.name", what));
            }
        }
        for group in &self.group {
            let place = || format!("group {}", group.name);
            let clients: Vec<String> = self.clients(&group.name).collect();
            if clients.iter().any(|client| client.starts_with("host:")) {
                if group.url_inspection {
                    let what = "it is entered by host name, which every device can choose, and has URL inspection";
                    warnings.push(Problem::new(place(), what));
                }
                let sees =
                    |zone: &&crate::Zone| zone.groups.as_ref().is_some_and(|groups| groups.contains(&group.name));
                if let Some(zone) = self.zone.iter().find(sees) {
                    let what = format!(
                        "it is entered by host name, which every device can choose, and sees the restricted zone {}",
                        zone.name
                    );
                    warnings.push(Problem::new(place(), what));
                }
            }
            if group.default.as_deref() == Some("block")
                && !clients.is_empty()
                && clients.iter().all(|client| client.starts_with("mac:") || client.starts_with("host:"))
            {
                let what = "it is strict, but a device can leave it with another MAC address or name; use a network or interface";
                warnings.push(Problem::new(place(), what));
            }
        }
        for list in &self.list {
            let place = || format!("list {}", list.name);
            if !self.group.iter().any(|group| group.lists.contains(&list.name)) {
                warnings.push(Problem::new(place(), "no group uses it"));
            }
            if list.alert.is_some() && self.receiver.is_empty() {
                warnings.push(Problem::new(place(), "there is no [[receiver]] for its alerts"));
            }
        }
        for (number, redirect) in (1..).zip(&self.redirect) {
            let Ok((from, _)) = pattern(&redirect.matches) else { continue };
            let covers = |zone: &&crate::Zone| name(&zone.name).is_ok_and(|zone| from.is_within(&zone));
            if let Some(zone) = self.zone.iter().find(covers) {
                let what = format!(
                    "{} is in the local zone {}, whose entries count instead; use a [[record]]",
                    redirect.matches, zone.name
                );
                warnings.push(Problem::new(format!("redirect {number}"), what));
            }
        }
        warnings.extend(self.url_warnings());
        warnings.extend(self.bypass_warnings());
        warnings.extend(self.receivers().iter().flatten().filter(|receiver| receiver.is_secret()).map(|receiver| {
            let what = "the address looks like a secret; put it into a file and use url_file";
            Problem::new(format!("receiver {}", receiver.settings.name), what)
        }));
        warnings
    }

    /// The group `default` first, then the others in their order.
    fn ordered(&self) -> impl Iterator<Item = &crate::Group> {
        let is_default = |group: &&crate::Group| group.name == "default";
        self.group.iter().filter(is_default).chain(self.group.iter().filter(move |group| !is_default(group)))
    }

    fn groups(&self) -> Result<Compiler, Problem> {
        let base = block_answer(&self.server.block_answer, &self.server.block_address)
            .map_err(|what| Problem::new("server.block_answer", what))?;
        let open = Group { allow: 0, block: 0, default: Action::Allow, answer: base };
        let mut compiler: Option<Compiler> = None;
        // The default group exists without an entry.
        if !self.group.iter().any(|group| group.name == "default") {
            compiler = Some(Compiler::new(open));
        }
        for group in self.ordered() {
            let wrong = |what: &str| Problem::new(format!("group {}", group.name), what);
            if !is_label(&group.name) {
                return Err(Problem::new(
                    "group",
                    "a name must consist of 1 to 40 of the characters a-z, 0-9, - and _",
                ));
            }
            if self.group.iter().filter(|other| other.name == group.name).count() > 1 {
                return Err(wrong("two groups have this name"));
            }
            let mut content = open;
            for name in &group.lists {
                let number = self.list.iter().position(|list| list.name == *name);
                let number = number.ok_or_else(|| wrong(&format!("there is no list {name:?}")))?;
                match self.list[number].action.as_str() {
                    "allow" => content.allow |= 1 << number,
                    _ => content.block |= 1 << number,
                }
            }
            if let Some(default) = &group.default {
                content.default = action(default).map_err(wrong)?;
            }
            if let Some(answer) = &group.block_answer {
                content.answer = block_answer(answer, &self.server.block_address).map_err(wrong)?;
            }
            let number = match &mut compiler {
                None => {
                    compiler = Some(Compiler::new(content));
                    0
                }
                Some(compiler) => compiler.add_group(content).map_err(|error| wrong(&error.to_string()))?,
            };
            let Some(compiler) = &mut compiler else { continue };
            for client in self.clients(&group.name) {
                add_client(compiler, &client, number).map_err(|what| wrong(&format!("client {client:?}: {what}")))?;
            }
        }
        compiler.ok_or_else(|| Problem::new("group", "there is no group"))
    }

    /// The set of groups with these names; all without names.
    pub(crate) fn mask(&self, names: Option<&Vec<String>>) -> Result<Mask, String> {
        let known = self.group_names();
        let Some(names) = names else { return Ok(mask(0..known.len())) };
        if names.is_empty() {
            return Err("the list of groups is empty; leave it out for all groups".into());
        }
        let number = |name: &String| {
            known.iter().position(|known| known == name).ok_or_else(|| format!("there is no group {name:?}"))
        };
        Ok(mask(names.iter().map(number).collect::<Result<Vec<_>, _>>()?))
    }

    fn rules(&self, compiler: &mut Compiler) -> Result<(), Problem> {
        for (number, rule) in (1..).zip(&self.rule) {
            let wrong = |what: &str| Problem::new(format!("rule {number}"), what);
            let action = action(&rule.action).map_err(wrong)?;
            let answer = match rule.answer.as_deref() {
                None => None,
                Some(_) if action == Action::Allow => return Err(wrong("a rule that allows has no answer")),
                Some("refused") => Some(BlockAnswer::Refused),
                Some("drop") => Some(BlockAnswer::Drop),
                Some(text) => Some(match addresses(text) {
                    Some((Some(v4), Some(v6))) => BlockAnswer::Address(v4, v6),
                    Some((Some(v4), None)) => BlockAnswer::AddressV4(v4),
                    Some(_) => return Err(wrong("an IPv6 address needs an IPv4 address before it")),
                    None => block_answer(text, &self.server.block_address)
                        .map_err(|_| wrong("the answer must be null, nodata, nxdomain, address, address-v4, refused, drop or an address; for another name use [[redirect]]"))?,
                }),
            };
            let groups = self.mask(rule.groups.as_ref()).map_err(|what| wrong(&what))?;
            let content = Rule { groups, action, answer };
            let expression = rule.matches.strip_prefix('/').and_then(|rest| rest.strip_suffix('/'));
            if let Some(expression) = expression {
                let types = rule.types.iter().map(|text| {
                    query_type(text).ok_or_else(|| {
                        wrong("a query type is unknown; use its name in capital letters, or for example TYPE65")
                    })
                });
                let listed = types.collect::<Result<Vec<_>, _>>()?;
                let types = if listed.is_empty() { Types::all() } else { Types { listed, except: false } };
                compiler.add_regex(expression, types, rule.invert, content);
            } else if rule.invert || !rule.types.is_empty() {
                return Err(wrong("types and invert need a regular expression between slashes"));
            } else {
                let (name, subdomains) = pattern(&rule.matches).map_err(wrong)?;
                compiler.add_rule(&name, subdomains, content);
            }
        }
        Ok(())
    }

    fn safe_search(&self, compiler: &mut Compiler) -> Result<(), Problem> {
        for (number, group) in self.group_names().into_iter().enumerate() {
            let Some(group) = self.group.iter().find(|other| other.name == group) else { continue };
            let mask = mask([number]);
            if group.safe_search {
                compiler.add_safe_search(mask, SafeSearch::Search);
            }
            match group.youtube.as_deref() {
                None => {}
                Some("strict") => compiler.add_safe_search(mask, SafeSearch::YoutubeStrict),
                Some("moderate") => compiler.add_safe_search(mask, SafeSearch::YoutubeModerate),
                Some(_) => {
                    return Err(Problem::new(format!("group {}", group.name), "youtube must be strict or moderate"));
                }
            }
        }
        Ok(())
    }

    /// The names of all groups. A group has the same number here as in the policy.
    pub fn group_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.ordered().map(|group| group.name.as_str()).collect();
        if names.first() != Some(&"default") {
            names.insert(0, "default");
        }
        names
    }

    /// The zone with the names of devices, and its number.
    pub fn device_zone(&self) -> Option<(u32, &str)> {
        (0..).zip(&self.zone).find(|(_, zone)| zone.dhcp).map(|(number, zone)| (number, &*zone.name))
    }

    /// What puts devices into a group: its own list, and the fixed addresses with its name.
    fn clients<'a>(&'a self, group: &'a str) -> impl Iterator<Item = String> + 'a {
        let own = self.group.iter().filter(move |one| one.name == group).flat_map(|one| one.clients.iter().cloned());
        let fixed = self.dhcp.iter().flat_map(|range| &range.fixed);
        own.chain(fixed.filter(move |fixed| fixed.group.as_deref() == Some(group)).map(Fixed::client))
    }

    fn local(&self, compiler: &mut Compiler) -> Result<(), Problem> {
        let mut devices = false;
        for zone in &self.zone {
            let wrong = |what: &str| Problem::new(format!("zone {}", zone.name), what);
            let own = name(&zone.name).map_err(wrong)?;
            if own.labels().last() == Some(b"local") {
                return Err(wrong("devices use names below local among themselves; use home.arpa or internal"));
            }
            if zone.dhcp && zone.forward.is_some() {
                return Err(wrong("another server knows this zone, so it cannot have the names of devices"));
            }
            if zone.dhcp && std::mem::replace(&mut devices, true) {
                return Err(wrong("another zone already has dhcp = true"));
            }
            let reverse = zone.reverse.iter().map(|text| {
                let network: Network = text.parse().map_err(wrong)?;
                Ok((network.address, network.prefix))
            });
            let public = match zone.hidden.as_deref() {
                None | Some("nxdomain") => false,
                Some("public") => true,
                Some(_) => return Err(wrong("hidden must be nxdomain or public")),
            };
            let forward =
                zone.forward.as_deref().map(|text| server(text).ok_or_else(|| wrong("forward is not an address")));
            compiler.add_zone(Zone {
                name: own,
                reverse: reverse.collect::<Result<_, Problem>>()?,
                groups: self.mask(zone.groups.as_ref()).map_err(|what| wrong(&what))?,
                public,
                forward: forward.transpose()?,
            });
        }
        for (number, record) in (1..).zip(&self.record) {
            let wrong = |what: &str| Problem::new(format!("record {number}"), what);
            let data = RecordData::parse(&record.rtype, &record.data).map_err(wrong)?;
            if record.ttl > 604_800 {
                return Err(wrong("the lifetime is longer than a week"));
            }
            compiler.add_record(&name(&record.name).map_err(wrong)?, data, record.ttl);
        }
        for (number, redirect) in (1..).zip(&self.redirect) {
            let wrong = |what: &str| Problem::new(format!("redirect {number}"), what);
            let (from, subdomains) = pattern(&redirect.matches).map_err(wrong)?;
            let target = match addresses(&redirect.to) {
                Some((v4, v6)) => Target::Address(v4, v6),
                None => Target::Name(name(&redirect.to).map_err(wrong)?),
            };
            if !subdomains && target == Target::Name(from) {
                return Err(wrong("it leads to itself"));
            }
            let groups = self.mask(redirect.groups.as_ref()).map_err(|what| wrong(&what))?;
            compiler.add_redirect(&from, subdomains, groups, target);
        }
        Ok(())
    }

    /// Names the entry that an error of the compiler is about.
    pub fn explain(&self, error: &CompileError) -> Problem {
        // The compiler counts rules from 0.
        match error {
            CompileError::Contradiction(a, b) => Problem::new(
                format!("rule {}", a + 1),
                format!("it says the opposite of rule {} for the same name and group", b + 1),
            ),
            CompileError::Regex(rule, what) => Problem::new(format!("rule {}", rule + 1), what),
            other => Problem::new("", other.to_string()),
        }
    }
}

fn add_client(compiler: &mut Compiler, client: &str, group: u8) -> Result<(), String> {
    let result = if let Some(text) = client.strip_prefix("mac:") {
        compiler.add_mac(mac(text).ok_or("it is not a MAC address such as 02:00:00:00:00:01")?, group)
    } else if let Some(text) = client.strip_prefix("host:") {
        compiler.add_host(&name(text)?, group)
    } else if let Some(text) = client.strip_prefix("if:") {
        compiler.add_interface(text, group)
    } else {
        let network: Network = client.parse()?;
        compiler.add_network(network.address, network.prefix, group)
    };
    result.map_err(|error| error.to_string())
}

fn action(text: &str) -> Result<Action, &'static str> {
    match text {
        "allow" => Ok(Action::Allow),
        "block" => Ok(Action::Block),
        _ => Err("it must be allow or block"),
    }
}

fn mask(groups: impl IntoIterator<Item = usize>) -> Mask {
    let mut mask = [0; 4];
    for group in groups {
        if let Some(word) = mask.get_mut(group / 64) {
            *word |= 1 << (group % 64);
        }
    }
    mask
}

/// Such names also serve as file names.
pub(crate) fn is_label(text: &str) -> bool {
    let allowed = |byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_');
    (1..=40).contains(&text.len()) && text.bytes().all(allowed)
}

/// Whether two servers with the same protocol cannot have these addresses at the same time.
pub(crate) fn overlap(one: std::net::SocketAddr, other: std::net::SocketAddr) -> bool {
    let all = one.ip().is_unspecified() || other.ip().is_unspecified();
    one.port() == other.port() && one.port() != 0 && one.is_ipv4() == other.is_ipv4() && (all || one.ip() == other.ip())
}

impl crate::schema::Oidc {
    fn check(&self) -> Result<(), (&'static str, String)> {
        let host = crate::webhook(&self.issuer).is_ok();
        if !host || self.issuer.contains(['?', '#']) {
            return Err(("issuer", "it must start with https:// and have no ? and no #".into()));
        }
        let word = |text: &str| (1..=256).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_graphic());
        if !word(&self.client_id) {
            return Err(("client_id", "it must have 1 to 256 characters without spaces".into()));
        }
        if !word(&self.second_factor) {
            let trusted = Self::TRUSTED;
            return Err(("second_factor", format!("it must be a value of acr or amr, or \"{trusted}\"")));
        }
        if self.secret_file.as_ref().is_some_and(|path| !path.is_absolute()) {
            return Err(("secret_file", "it must be a complete path".into()));
        }
        let ca = self.ca.as_ref().map(|pem| pacod_gate_resolver::tls::authorities(pem.as_bytes()));
        ca.transpose().map_err(|error| ("ca", error.to_string()))?;
        Ok(())
    }
}
