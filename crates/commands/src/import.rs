//! `import`: a new configuration from the settings of Pi-hole or AdGuard Home.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

use pacod_gate_config::import::pihole::{self, Export};
use pacod_gate_config::import::{Imported, adguard, sqlite, yaml};
use pacod_gate_control::{Store, printable};

use crate::Finished;

/// What a new installation begins with.
const EXAMPLE: &str = include_str!("../../../packaging/config.example.toml");

/// The other program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum From {
    /// A directory with the content of an export (Teleporter).
    PiHole,
    /// The file `AdGuardHome.yaml`.
    AdGuard,
}

/// Writes the configuration to the standard output, and the report to the other one. Activates nothing.
pub fn run(from: From, path: &str, store: &Store) -> Finished {
    let base = if store.active()?.is_some() { store.text()? } else { EXAMPLE.into() };
    // Then nobody has chosen the servers in it.
    let fresh = base == EXAMPLE;
    let path = Path::new(path);
    let result = match from {
        From::AdGuard => {
            let text =
                read(path, yaml::MAX_YAML)?.ok_or_else(|| format!("{}: there is no such file", path.display()))?;
            adguard::import(&utf8(path, text)?, &base, fresh)
        }
        From::PiHole => {
            if !path.is_dir() {
                return Err(format!(
                    "{}: unpack the export of Pi-hole into a new directory, and name that directory",
                    path.display()
                )
                .into());
            }
            let place = path.join("etc/pihole");
            let place = if place.is_dir() { place } else { path.into() };
            let file = |name: &str, limit| read(&place.join(name), limit);
            let text = |name: &str, limit| file(name, limit)?.map(|text| utf8(&place.join(name), text)).transpose();
            let settings = text("pihole.toml", pihole::MAX_SETTINGS)?;
            let database = file("gravity.db", sqlite::MAX_DATABASE)?;
            if settings.is_none() || database.is_none() {
                return Err(format!(
                    "{}: pihole.toml or gravity.db is missing; an export of Pi-hole 6 (Settings, Teleporter) is needed",
                    place.display()
                )
                .into());
            }
            let leases = text("dhcp.leases", pihole::MAX_SETTINGS)?;
            let export =
                Export { settings: settings.as_deref(), database: database.as_deref(), leases: leases.as_deref() };
            pihole::import(export, &base, fresh)
        }
    };
    let imported = result.map_err(|problem| problem.to_string())?;
    io::stdout().write_all(imported.text.as_bytes())?;
    Ok(io::stderr().write_all(report(&imported).as_bytes())?)
}

fn report(imported: &Imported) -> String {
    let taken = if imported.taken.is_empty() { "nothing".into() } else { imported.taken.join(", ") };
    let mut text = format!("taken over: {taken}\n");
    for (title, lines) in
        [("taken over, but not quite the same", &imported.different), ("not taken over", &imported.left)]
    {
        if !lines.is_empty() {
            text += &format!("\n{title} ({}):\n", lines.len());
            lines.iter().for_each(|line| text += &format!("- {}\n", printable(line)));
        }
    }
    text + "\nNothing is active yet. Read the new configuration, then use: pacod-gate check <file>, pacod-gate apply <file>\n"
}

fn utf8(path: &Path, bytes: Vec<u8>) -> Result<String, String> {
    String::from_utf8(bytes).map_err(|_| format!("{}: this is no text in UTF-8", path.display()))
}

/// `None` if there is no such file.
fn read(path: &Path, limit: usize) -> Result<Option<Vec<u8>>, String> {
    let wrong = |error: io::Error| format!("{}: {error}", path.display());
    let file = match File::open(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        file => file.map_err(wrong)?,
    };
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes).map_err(wrong)?;
    if bytes.len() > limit {
        return Err(format!("{}: the file is larger than {} MB", path.display(), limit >> 20));
    }
    Ok(Some(bytes))
}
