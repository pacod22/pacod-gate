//! The users and what they may do. Their file is only for `control`: not even `dns` can read it.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::secret::{Password, Totp};
use crate::audit::{Action, Actor, Audit, Change};

/// An entry with a name of its own.
pub(crate) trait Named {
    fn name(&self) -> &str;
}

impl Named for User {
    fn name(&self) -> &str {
        &self.name
    }
}

/// Longest file, in bytes.
const MAX_FILE: u64 = 1 << 20;
/// Most entries of a file.
const MOST: usize = 100;

/// What somebody may do. Each one may also do what those before it may do.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Only for app passwords: another instance that fetches the policy, and may do nothing else.
    Instance,
    /// Looks at everything except the configuration.
    Viewer,
    /// Also pauses blocking and loads lists.
    Operator,
    /// Everything.
    Administrator,
}

impl Role {
    /// Reads the word for a role.
    pub fn parse(text: &str) -> Option<Role> {
        [Role::Instance, Role::Viewer, Role::Operator, Role::Administrator].into_iter().find(|role| role.word() == text)
    }

    /// The word for it.
    pub fn word(self) -> &'static str {
        match self {
            Role::Instance => "instance",
            Role::Viewer => "viewer",
            Role::Operator => "operator",
            Role::Administrator => "administrator",
        }
    }
}

/// An account at a provider. A mail address or a name could belong to somebody else tomorrow.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Link {
    pub issuer: String,
    pub subject: String,
}

/// Somebody who can log in.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct User {
    pub name: String,
    pub role: Role,
    /// Without one, only a code from the local command line lets the user in.
    pub password: Option<Password>,
    pub totp: Option<Totp>,
    /// The account at the provider of single sign-on that belongs to this user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<Link>,
    /// Grows with each change of password, role or second factor. Older sessions end with it.
    pub generation: u64,
}

/// Never shows what is secret.
impl std::fmt::Debug for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("User").field("name", &self.name).field("role", &self.role).finish_non_exhaustive()
    }
}

/// The entries of a file, for example all users.
#[derive(Debug)]
pub(crate) struct Table<T> {
    path: PathBuf,
    pub audit: Audit,
    pub list: Vec<T>,
}

impl<T: Named + Clone + Serialize + DeserializeOwned> Table<T> {
    /// Reads the file. A damaged one is an error and not the same as no users: otherwise anybody could
    /// become the first administrator.
    pub(crate) fn load(directory: &Path, file: &str, audit: Audit) -> Result<Table<T>, String> {
        let path = directory.join(file);
        let wrong = |what: String| format!("{}: {what}", path.display());
        let list = match File::open(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(wrong(error.to_string())),
            Ok(file) => {
                let mut text = Vec::new();
                file.take(MAX_FILE).read_to_end(&mut text).map_err(|error| wrong(error.to_string()))?;
                // Without details: they could show parts of the file.
                serde_json::from_slice(&text).map_err(|_| wrong("it is damaged".into()))?
            }
        };
        Ok(Table { path, audit, list })
    }

    pub(crate) fn get(&self, name: &str) -> Option<&T> {
        self.list.iter().find(|entry| entry.name() == name)
    }

    /// Changes what nobody needs to know: the last code that was used. If anything fails, nothing has
    /// changed.
    pub(crate) fn note<R>(&mut self, change: impl FnOnce(&mut Vec<T>) -> Result<R, String>) -> Result<R, String> {
        self.edit(None, change)
    }

    /// Changes the entries, and writes down who did it and what it was. `about` contains nothing secret.
    pub(crate) fn change(
        &mut self,
        by: &Actor,
        about: String,
        change: impl FnOnce(&mut Vec<T>) -> Result<(), String>,
    ) -> Result<(), String> {
        self.edit(Some((by, about)), change)
    }

    fn edit<R>(
        &mut self,
        told: Option<(&Actor, String)>,
        change: impl FnOnce(&mut Vec<T>) -> Result<R, String>,
    ) -> Result<R, String> {
        let mut list = self.list.clone();
        let result = change(&mut list)?;
        if list.len() > MOST {
            return Err(format!("at most {MOST} are possible"));
        }
        let write = || self.write(&list).map_err(|error| format!("{}: {error}", self.path.display()));
        match told {
            Some((by, about)) => {
                let change = Change { action: Action::User, about, difference: String::new() };
                self.audit.change(by, change, write)?;
            }
            None => write()?,
        }
        self.list = list;
        Ok(result)
    }

    /// In the directory itself, and never readable for anybody else, not even for a moment.
    fn write(&self, list: &[T]) -> io::Result<()> {
        let new = self.path.with_extension("new");
        match fs::remove_file(&new) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
        file.write_all(&serde_json::to_vec(list)?)?;
        file.sync_all()?;
        fs::rename(&new, &self.path)?;
        File::open(self.path.parent().unwrap_or(Path::new("/")))?.sync_all()
    }
}

/// Whether these can be all users: from a backup, whose content nobody has checked before.
pub(crate) fn are_users(list: &[User]) -> Result<(), String> {
    let mut names: Vec<&str> = list.iter().map(|user| &*user.name).collect();
    names.sort_unstable();
    names.dedup();
    if names.len() != list.len() || list.len() > MOST || !names.iter().all(|name| is_name(name)) {
        return Err("the users of the backup are not possible".into());
    }
    if list.iter().any(|user| user.role == Role::Instance) {
        return Err("a user of the backup has a role that is only for app passwords".into());
    }
    Ok(())
}

/// Whether a name can belong to a user or an app password.
pub(crate) fn is_name(text: &str) -> bool {
    let good =
        |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'_' | b'@');
    (1..=64).contains(&text.len()) && text.bytes().all(good)
}
