//! Changes the firewall: the only part of this program that does, and never a process that goes on
//! running. The rules come from the configuration through one fixed form ([`FirewallRules`]), are
//! checked again here, and are shown before they are used.

use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use pacod_gate_config::{FirewallRules, Format, MAX_RULES, NO_RULES};
use pacod_gate_control::{APPROVED, Firewall, Store};
use pacod_gate_sys::user;

use crate::Finished;

/// Where systems have the program that changes the firewall.
const NFT: [&str; 4] = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/usr/local/sbin/nft"];

/// What to do with the firewall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Shows the rules of the active configuration. `None` is the form for this program.
    Show(Option<Format>),
    /// Shows them, asks, and uses them from now on.
    Activate,
    /// Removes them for good.
    Remove,
    /// Uses what was approved before; for the start of the system.
    Load,
    /// Removes them until the next start of the system.
    Unload,
}

impl Action {
    /// `None` is wrong usage.
    pub fn parse(words: &[&str]) -> Option<Action> {
        Some(match words {
            ["show"] => Action::Show(Some(Format::Own)),
            ["show", "--format", format] => Action::Show(match *format {
                "nftables" => Some(Format::Nftables),
                "iptables" => Some(Format::Iptables),
                "addresses" => Some(Format::Addresses),
                "internal" => None,
                _ => return None,
            }),
            ["activate"] => Action::Activate,
            ["remove"] => Action::Remove,
            ["load"] => Action::Load,
            ["unload"] => Action::Unload,
            _ => return None,
        })
    }
}

/// The rules of the active configuration as text.
pub fn show(store: &Store, format: Option<Format>) -> Result<String, Box<dyn std::error::Error>> {
    let (config, _) = store.load()?;
    let rules = config.firewall()?.ok_or("there are no rules, because bypass.interfaces is empty")?;
    Ok(match format {
        Some(format) => rules.text(format)?,
        None => serde_json::to_string(&rules)?,
    })
}

/// Everything except [`Action::Show`]. Needs the rights of the administrator.
pub fn change(action: Action, store: &Store) -> Finished {
    if user::effective() != 0 {
        return Err("only the administrator (root) can change the firewall".into());
    }
    let approved = Path::new(APPROVED);
    match action {
        Action::Show(_) => Err("this does not change anything".into()),
        Action::Activate => {
            let text = propose(store)?;
            let rules = read(&text)?;
            let shown = rules.text(Format::Own)?;
            println!("{shown}\nThe firewall of this machine will get these rules. Go on? Type yes:");
            let mut answer = String::new();
            io::stdin().lock().take(100).read_line(&mut answer)?;
            if answer.trim() != "yes" {
                return Err("nothing was changed".into());
            }
            note(store, Firewall::Activate)?;
            let activate = || -> Finished {
                nft(&shown)?;
                // Only what works is used again at the next start.
                if let Err(error) = write(approved, &serde_json::to_vec(&rules)?) {
                    nft(NO_RULES)?;
                    return Err(format!("{APPROVED}: {error}; the rules were removed again").into());
                }
                Ok(())
            };
            if let Err(error) = activate() {
                // The first error is the one that matters.
                let _ = note(store, Firewall::Failed);
                return Err(error);
            }
            println!("the rules are active; to remove them: pacod-gate firewall remove");
            if !starts_with_the_system() {
                println!("after a restart of the system they are missing; for that: rc-update add {SERVICE}");
            }
            Ok(())
        }
        Action::Remove => {
            // Rules can lock people out, so this always works.
            if store.root().exists() && note(store, Firewall::Remove).is_err() {
                eprintln!("warning: the audit log has no entry about this");
            }
            if let Err(error) = nft(NO_RULES) {
                let _ = note(store, Firewall::Failed);
                return Err(error);
            }
            match fs::remove_file(approved) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => Err(format!("{APPROVED}: {error}").into()),
                _ => {
                    println!("the rules are removed");
                    Ok(())
                }
            }
        }
        Action::Load => {
            let mut text = String::new();
            let file = fs::File::open(approved).map_err(|error| format!("{APPROVED}: {error}"))?;
            file.take(MAX_RULES as u64 + 1).read_to_string(&mut text)?;
            nft(&read(&text)?.text(Format::Own)?)
        }
        // Without the program, there can be no rules of ours.
        Action::Unload if program().is_none() => Ok(()),
        Action::Unload => nft(NO_RULES),
    }
}

/// The service that loads the rules when the system starts.
const SERVICE: &str = "pacod-gate-firewall";

/// Whether OpenRC starts the service. For systemd, the package has switched it on.
fn starts_with_the_system() -> bool {
    let Ok(levels) = fs::read_dir("/etc/runlevels") else { return true };
    levels.flatten().any(|level| level.path().join(SERVICE).symlink_metadata().is_ok())
}

/// Reads rules from a file or another process.
fn read(text: &str) -> Result<FirewallRules, Box<dyn std::error::Error>> {
    if text.len() > MAX_RULES {
        return Err("the rules are too long".into());
    }
    let rules: FirewallRules = serde_json::from_str(text)?;
    rules.check()?;
    Ok(rules)
}

/// Lets the owner of the configuration read it: files that others can change are nothing for the
/// administrator.
fn propose(store: &Store) -> Result<String, Box<dyn std::error::Error>> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::CommandExt;
    let owner = fs::metadata(store.root()).map_err(|error| format!("{}: {error}", store.root().display()))?;
    let mut child = Command::new(std::env::current_exe()?);
    child.args(["firewall", "show", "--format", "internal", "--state"]).arg(store.root());
    child.env_clear().current_dir("/").uid(owner.uid()).gid(owner.gid()).stdin(Stdio::null()).stdout(Stdio::piped());
    let mut child = child.spawn()?;
    let mut text = String::new();
    if let Some(stdout) = child.stdout.take() {
        stdout.take(MAX_RULES as u64 + 1).read_to_string(&mut text)?;
    }
    // It has said itself what went wrong.
    if child.wait()?.success() { Ok(text) } else { Err("nothing was changed".into()) }
}

/// Writes into the audit log what is about to happen, with the rights of the owner of the log.
fn note(store: &Store, what: Firewall) -> Finished {
    let mut child = Command::new(std::env::current_exe()?);
    child.args(["note-firewall", what.word(), "--state"]).arg(store.root()).stdin(Stdio::null());
    // It has said itself what went wrong.
    if child.status()?.success() { Ok(()) } else { Err("nothing was changed".into()) }
}

fn program() -> Option<&'static Path> {
    NFT.iter().map(Path::new).find(|path| path.exists())
}

/// Gives rules to the system. It takes all of them or none.
fn nft(rules: &str) -> Finished {
    let program = program().ok_or("the program nft is missing; install the package nftables")?;
    let mut child = Command::new(program);
    child.args(["-f", "-"]).env_clear().current_dir("/").stdin(Stdio::piped());
    let mut child = child.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // An error shows in the result of the program.
        let _ = stdin.write_all(rules.as_bytes());
    }
    if child.wait()?.success() { Ok(()) } else { Err("nft has refused the rules; nothing was changed".into()) }
}

/// Replaces the file in one step. Everybody may read it, so that `status` can compare it.
fn write(path: &Path, content: &[u8]) -> io::Result<()> {
    let directory = path.parent().unwrap_or(Path::new("/"));
    // Whatever the umask is.
    let open = |mode| <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(mode);
    if !directory.exists() {
        fs::create_dir(directory)?;
        fs::set_permissions(directory, open(0o755))?;
    }
    let new = path.with_extension("new");
    match fs::remove_file(&new) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(&new)?;
    file.set_permissions(open(0o644))?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::rename(&new, path)?;
    fs::File::open(directory)?.sync_all()
}
