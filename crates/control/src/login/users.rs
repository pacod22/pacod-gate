//! The users and what they may do. Their file is only for `control`: not even `dns` can read it.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::secret::{Password, Totp};
use crate::audit::{Action, Actor, Audit, Change};

/// Longest file, in bytes.
const MAX_FILE: u64 = 1 << 20;
const MAX_USERS: usize = 100;

/// What somebody may do. Each one may also do what those before it may do.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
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
        [Role::Viewer, Role::Operator, Role::Administrator].into_iter().find(|role| role.word() == text)
    }

    /// The word for it.
    pub fn word(self) -> &'static str {
        match self {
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

/// All users, as in their file.
#[derive(Debug)]
pub(crate) struct Users {
    path: PathBuf,
    pub audit: Audit,
    pub list: Vec<User>,
}

impl Users {
    /// Reads the file. A damaged one is an error and not the same as no users: otherwise anybody could
    /// become the first administrator.
    pub(crate) fn load(directory: &Path, audit: Audit) -> Result<Users, String> {
        let path = directory.join("users.json");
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
        Ok(Users { path, audit, list })
    }

    pub(crate) fn get(&self, name: &str) -> Option<&User> {
        self.list.iter().find(|user| user.name == name)
    }

    /// Changes what nobody needs to know: the last code that was used. If anything fails, nothing has
    /// changed.
    pub(crate) fn note<T>(&mut self, change: impl FnOnce(&mut Vec<User>) -> Result<T, String>) -> Result<T, String> {
        self.edit(None, change)
    }

    /// Changes the users, and writes down who did it and what it was. `about` contains nothing secret.
    pub(crate) fn change(
        &mut self,
        by: &Actor,
        about: String,
        change: impl FnOnce(&mut Vec<User>) -> Result<(), String>,
    ) -> Result<(), String> {
        self.edit(Some((by, about)), change)
    }

    fn edit<T>(
        &mut self,
        told: Option<(&Actor, String)>,
        change: impl FnOnce(&mut Vec<User>) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut list = self.list.clone();
        let result = change(&mut list)?;
        if list.len() > MAX_USERS {
            return Err(format!("at most {MAX_USERS} users are possible"));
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
    fn write(&self, list: &[User]) -> io::Result<()> {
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

/// Whether a name can belong to a user.
pub(crate) fn is_name(text: &str) -> bool {
    let good =
        |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'_' | b'@');
    (1..=64).contains(&text.len()) && text.bytes().all(good)
}
