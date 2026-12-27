//! `ca new` and `ca sign`: the certificate authority for the URL gateway. Only on this machine and only
//! with the passphrase; no process of the gateway can do it, and the API does not know it.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, fchown};
use std::path::Path;
use std::time::SystemTime;

use pacod_gate_control::{Store, seal, unseal};
use pacod_gate_gateway::{Authority, Root, sign};
use pacod_gate_sys::user;

use crate::Finished;
use crate::backup::passphrase;
use crate::cli::{say, time};

/// The first line of the file with the key.
const PURPOSE: &str = "pacod-gate root key";
const KEY: &str = "root.key";
const CERTIFICATE: &str = "root.pem";
/// Longest file that is read.
const LONGEST: u64 = 64 << 10;

/// What to do with which directory.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// `ca new <directory>`
    New,
    /// `ca sign <directory>`
    Sign,
}

/// Carries it out.
pub fn run(action: &Action, directory: &str, passphrase_file: Option<&str>, store: &Store) -> Finished {
    match action {
        Action::New => new(Path::new(directory), passphrase_file),
        Action::Sign => renew(Path::new(directory), passphrase_file, store),
    }
}

/// Never in place of another file.
fn create(path: &Path, mode: u32, content: &[u8]) -> io::Result<File> {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(mode).open(path)?;
    file.write_all(content)?;
    file.sync_all()?;
    Ok(file)
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    let mut content = Vec::new();
    let result = File::open(path).and_then(|file| file.take(LONGEST).read_to_end(&mut content));
    result.map(|_| content).map_err(|error| format!("{}: {error}", path.display()))
}

fn new(directory: &Path, passphrase_file: Option<&str>) -> Finished {
    let wrong = |path: &Path, error: io::Error| format!("{}: {error}", path.display());
    let (key, certificate) = (directory.join(KEY), directory.join(CERTIFICATE));
    // Before the question, so that nobody types a passphrase in vain.
    if let Some(path) = [&key, &certificate].into_iter().find(|path| path.symlink_metadata().is_ok()) {
        return Err(format!("{} exists already; choose another directory", path.display()).into());
    }
    DirBuilder::new().recursive(true).mode(0o700).create(directory).map_err(|error| wrong(directory, error))?;
    let passphrase = passphrase(passphrase_file, true)?;
    let root = Root::new(SystemTime::now())?;
    let sealed = seal(PURPOSE, &passphrase, &serde_json::to_vec(&root)?)?;
    // Nobody wants to learn on the day when it is needed that something is wrong with it.
    unseal(PURPOSE, &passphrase, &sealed)?;
    create(&key, 0o600, &sealed).map_err(|error| wrong(&key, error))?;
    if let Err(error) = create(&certificate, 0o644, root.certificate.as_bytes()) {
        // Only the file that was made here, and that is of no use alone.
        let _ = fs::remove_file(&key);
        return Err(wrong(&certificate, error).into());
    }
    File::open(directory).and_then(|directory| directory.sync_all()).map_err(|error| wrong(directory, error))?;
    say(&format!(
        "{}: install this certificate on the devices whose group has url_inspection = true, and only there\n\
         {}: keep it away from this machine, for example on a USB stick in a safe place. Together with the \
         passphrase it is needed for every new host with a [[url_rule]], and twice a year\n\
         next: pacod-gate ca sign {}\n",
        certificate.display(),
        key.display(),
        directory.display()
    ))
}

fn renew(directory: &Path, passphrase_file: Option<&str>, store: &Store) -> Finished {
    let hosts = store.load()?.0.url_hosts();
    if hosts.is_empty() {
        return Err("the active configuration has no [[url_rule]], so there is nothing to sign".into());
    }
    let sealed = read(&directory.join(KEY))?;
    let passphrase = passphrase(passphrase_file, false)?;
    let root: Root = serde_json::from_slice(&unseal(PURPOSE, &passphrase, &sealed)?)
        .map_err(|_| "the file with the key is damaged")?;
    let authority = sign(&root, hosts, SystemTime::now())?;
    replace(&store.gateway_directory(), &authority)?;
    say(&format!("until {}, for {}\n", time(authority.until as i64), authority.hosts.join(", ")))
}

/// Puts the file in its place in one step. It belongs to the user of the gateway, like the directory.
fn replace(directory: &Path, authority: &Authority) -> Finished {
    let wrong = |error: io::Error| format!("{}: {error}", directory.display());
    if !directory.exists() {
        DirBuilder::new().mode(0o700).create(directory).map_err(wrong)?;
    }
    let owner = fs::symlink_metadata(directory).map_err(wrong)?;
    if !owner.is_dir() {
        return Err(format!("{} is not a directory", directory.display()).into());
    }
    let new = directory.join("authority.new");
    match fs::remove_file(&new) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(wrong(error).into()),
        _ => {}
    }
    let file = create(&new, 0o600, &serde_json::to_vec(authority)?).map_err(wrong)?;
    if user::effective() == 0 {
        fchown(&file, Some(owner.uid()), Some(owner.gid())).map_err(wrong)?;
        file.sync_all().map_err(wrong)?;
    }
    fs::rename(&new, directory.join("authority")).map_err(wrong)?;
    File::open(directory).and_then(|directory| directory.sync_all()).map_err(wrong)?;
    Ok(())
}
