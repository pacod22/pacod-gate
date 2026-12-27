//! `backup` and `restore`: files and passphrases, which the control process never sees by name.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::process::{Command, Stdio};

use pacod_gate_control::{
    Call, Caller, Failure, Restored, Service, Store, backup_order, has_newer_lists, printable, read_backup, request,
};

use crate::Finished;
use crate::cli::{as_owner, asking, other_owner, say, show_applied, time};

/// Most bytes of a file with a passphrase.
const MAX_PASSPHRASE: u64 = 1024;

/// What to do, with the names of the files. `-` is standard output or standard input.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// `backup <file>`
    Backup,
    /// `restore <file>`
    Restore,
}

/// Carries it out.
pub fn run(action: &Action, file: &str, passphrase_file: Option<&str>, store: Store) -> Finished {
    match action {
        Action::Backup => backup(file, passphrase_file, store),
        Action::Restore => restore(file, passphrase_file, store),
    }
}

fn backup(path: &str, passphrase_file: Option<&str>, store: Store) -> Finished {
    use std::os::unix::fs::OpenOptionsExt;
    if path == "-" {
        if io::stdout().is_terminal() {
            return Err("a backup is no text for a terminal; name a file".into());
        }
        let passphrase = passphrase(passphrase_file, true)?;
        return make(&passphrase, store, None);
    }
    // Before the question, so that nobody types a passphrase in vain. Never in place of another file.
    let file = OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(path);
    let file = file.map_err(|error| format!("{path}: {error}"))?;
    let work = || -> Finished {
        let passphrase = passphrase(passphrase_file, true)?;
        let newer = has_newer_lists(&store).unwrap_or(false);
        make(&passphrase, store, Some(&file))?;
        file.sync_all()?;
        // Nobody wants to learn on the day when it is needed that something is wrong with it.
        let found = read_backup(io::BufReader::new(File::open(path)?), &passphrase)?;
        if newer {
            eprintln!(
                "warning: the active version was made with older lists than the ones that are here now; the backup \
                 contains the newer ones"
            );
        }
        eprintln!(
            "Not in it: private keys and certificates, files with passwords of other services, app passwords, and \
             logs. Without the passphrase, nobody can read the backup, not even you."
        );
        say(&format!(
            "{path}: version {}, {} lists, {} users, {} leases; read again and complete\n",
            found.origin.version,
            found.lists.len(),
            found.users.len(),
            found.leases
        ))
    };
    let result = work();
    if result.is_err() {
        // Only the file that was made here, and that is of no use.
        let _ = fs::remove_file(path);
    }
    result
}

/// Writes a backup to this file, or to standard output.
fn make(passphrase: &str, store: Store, file: Option<&File>) -> Finished {
    if let Some(owner) = other_owner(&store, false) {
        let mut process = as_owner(owner, &["backup", "-"], &store)?;
        process.stdin(Stdio::piped());
        if let Some(file) = file {
            process.stdout(file.try_clone()?);
        }
        return feed(process, passphrase, io::empty());
    }
    let mut out: Box<dyn Write> = match file {
        Some(file) => Box::new(file.try_clone()?),
        None => Box::new(io::stdout()),
    };
    let service = Service::new(store, std::env::current_exe()?);
    let (mut failed, body) = (None, backup_order(passphrase));
    let mut write = |part: Vec<u8>| {
        failed = out.write_all(&part).err();
        failed.is_none()
    };
    let result = match request(&service.store().api_socket(), &Call::Backup, body.clone(), None, &mut write) {
        Some(result) => result,
        None => service.call(&Caller::Local { uid: asking() }, Call::Backup, &body, &mut write),
    };
    // For example a full disk: more useful than what follows from it.
    if let Some(error) = failed {
        return Err(error.into());
    }
    result?;
    Ok(out.flush()?)
}

fn restore(path: &str, passphrase_file: Option<&str>, store: Store) -> Finished {
    let file = match path {
        "-" => None,
        path => Some(File::open(path).map_err(|error| format!("{path}: {error}"))?),
    };
    let passphrase = passphrase(passphrase_file, false)?;
    // After the line with the passphrase, if that came from there too.
    let mut input: Box<dyn Read + Send> = match file {
        Some(file) => Box::new(file),
        None => Box::new(io::stdin()),
    };
    if let Some(owner) = other_owner(&store, false) {
        let mut process = as_owner(owner, &["restore", "-"], &store)?;
        process.stdin(Stdio::piped());
        return feed(process, &passphrase, input);
    }
    let service = Service::new(store, std::env::current_exe()?);
    let mut answer = Vec::new();
    let mut read = |part: Vec<u8>| {
        answer.extend(part);
        true
    };
    let order = backup_order(&passphrase);
    let result = if pacod_gate_control::is_running(&service.store().api_socket()) {
        request(&service.store().api_socket(), &Call::Restore, order, Some(input), &mut read)
            .unwrap_or_else(|| Err(Failure::new(503, "the control process has just stopped; try again")))
    } else {
        service.restore_from(&Caller::Local { uid: asking() }, &mut (&order[..]).chain(&mut input), &mut read)
    };
    result?;
    let Restored { backup, applied, missing } = serde_json::from_slice(&answer)?;
    let users: Vec<String> = backup.users.iter().map(|name| printable(name)).collect();
    let users = if users.is_empty() { "none".into() } else { users.join(", ") };
    for path in missing {
        eprintln!("warning: {} is missing; a backup never contains it", printable(&path));
    }
    say(&format!(
        "from a backup of {}, there version {}: {} lists; {} leases; users: {users}\n{}",
        time(backup.origin.time),
        backup.origin.version,
        backup.lists.len(),
        backup.leases,
        show_applied(&applied)
    ))
}

/// Gives a process the passphrase and what follows, and waits for its end.
fn feed(mut process: Command, passphrase: &str, mut rest: impl Read) -> Finished {
    let mut process = process.spawn()?;
    if let Some(mut stdin) = process.stdin.take() {
        // If it stops early, its result says why.
        let _ = writeln!(stdin, "{passphrase}").and_then(|()| io::copy(&mut rest, &mut stdin));
    }
    let status = process.wait()?;
    if status.success() { Ok(()) } else { Err("it did not work; see above".into()) }
}

/// From a file, from somebody at the keyboard, or from the first line of standard input. Never from the
/// command line itself, which every user of the system can see.
pub(crate) fn passphrase(file: Option<&str>, is_new: bool) -> Result<String, String> {
    if let Some(path) = file {
        let mut text = String::new();
        let read = File::open(path).and_then(|file| file.take(MAX_PASSPHRASE).read_to_string(&mut text));
        read.map_err(|error| format!("{path}: {error}"))?;
        return Ok(text.trim_end_matches(['\r', '\n']).into());
    }
    if !io::stdin().is_terminal() {
        return line();
    }
    let hidden = Hidden::new();
    if hidden.is_none() {
        eprintln!("Careful: what you type can be seen here.");
    }
    let ask = |what: &str| {
        eprint!("{what}: ");
        let line = line();
        if hidden.is_some() {
            eprintln!();
        }
        line
    };
    let passphrase = ask(if is_new { "New passphrase, 12 characters or more" } else { "Passphrase" })?;
    if is_new && ask("Again")? != passphrase {
        return Err("these are two different passphrases".into());
    }
    Ok(passphrase)
}

fn line() -> Result<String, String> {
    let mut line = String::new();
    io::stdin().lock().take(MAX_PASSPHRASE).read_line(&mut line).map_err(|error| error.to_string())?;
    Ok(line.trim_end_matches(['\r', '\n']).into())
}

/// A terminal that does not show what somebody types, until this value is gone.
struct Hidden;

impl Hidden {
    fn new() -> Option<Hidden> {
        stty("-echo").then_some(Hidden)
    }
}

impl Drop for Hidden {
    fn drop(&mut self) {
        stty("echo");
    }
}

fn stty(word: &str) -> bool {
    Command::new("stty").arg(word).stderr(Stdio::null()).status().is_ok_and(|status| status.success())
}
