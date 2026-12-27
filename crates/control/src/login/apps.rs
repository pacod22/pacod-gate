//! App passwords: for programs that use the API without a person.

use serde::{Deserialize, Serialize};

use super::secret::{equal, hash_of, hex, random};
use super::users::{Named, Role};

/// Longest time that one can count.
pub(crate) const LONGEST_DAYS: u32 = 366;
const DAY: i64 = 24 * 3600;
/// So that people and programs that search for secrets recognise it.
const START: &str = "pgapp_";
/// A clock that is corrected may go back this many seconds.
const CORRECTED: i64 = 300;

/// An app password, as in its file.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct App {
    pub name: String,
    /// SHA-256. The password is random and long, so nobody can try all of them.
    hash: String,
    pub role: Role,
    /// In seconds since 1970.
    since: i64,
    pub until: i64,
    /// The user who has made it. Without one, it was the command line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

impl Named for App {
    fn name(&self) -> &str {
        &self.name
    }
}

/// Without the hash.
impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App").field("name", &self.name).field("role", &self.role).finish_non_exhaustive()
    }
}

/// An app password, without anything secret.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct AppPassword {
    /// The name.
    pub name: String,
    /// What it was made for.
    pub role: Role,
    /// What it may do now: nothing if it has ended, and never more than its owner.
    pub now: Option<Role>,
    /// When it was made, in seconds since 1970.
    pub since: i64,
    /// When it ends.
    pub until: i64,
    /// The user who has made it. Without one, it was the command line.
    pub owner: Option<String>,
}

/// One that was just made.
#[derive(Clone, Deserialize, Serialize)]
pub struct NewAppPassword {
    /// It is shown only this one time.
    pub password: String,
    /// When it ends, in seconds since 1970.
    pub until: i64,
}

/// Without the password.
impl std::fmt::Debug for NewAppPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAppPassword").field("until", &self.until).finish_non_exhaustive()
    }
}

impl App {
    /// Returns the password too.
    pub(crate) fn new(
        name: &str,
        role: Role,
        days: u32,
        owner: Option<String>,
        now: i64,
    ) -> Result<(String, App), String> {
        let password = format!("{START}{}", hex(&random::<32>()?));
        let hash = hex(&hash_of(&password));
        Ok((password, App { name: name.into(), hash, role, since: now, until: now + i64::from(days) * DAY, owner }))
    }

    pub(crate) fn fits(&self, password: &str) -> bool {
        equal(self.hash.as_bytes(), hex(&hash_of(password)).as_bytes())
    }

    /// Whether it counts at this moment. Before its beginning, the clock is wrong, and then nobody knows
    /// whether it has ended.
    pub(crate) fn counts(&self, now: i64) -> bool {
        (self.since - CORRECTED..self.until).contains(&now)
    }

    pub(crate) fn is_of(&self, user: &str) -> bool {
        self.owner.as_deref() == Some(user)
    }

    pub(crate) fn show(&self, role: Option<Role>, now: i64) -> AppPassword {
        AppPassword {
            name: self.name.clone(),
            role: self.role,
            now: role.filter(|_| self.counts(now)),
            since: self.since,
            until: self.until,
            owner: self.owner.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_ends_and_a_wrong_clock_does_not_help() {
        let begun = 1_800_000_000;
        let (password, app) = App::new("a", Role::Viewer, 2, None, begun).expect("random numbers");
        assert!(password.starts_with(START) && password.len() == START.len() + 64);
        assert!(app.fits(&password) && !app.fits("") && !app.fits(&password[..69]) && !app.fits(&app.hash));
        assert!(!serde_json::to_string(&app).expect("JSON").contains(&password[START.len()..]));
        for (now, counts) in [
            (begun, true),
            (begun - 2, true),
            (begun + 2 * DAY - 1, true),
            (begun + 2 * DAY, false),
            (begun + 900 * DAY, false),
            (begun - DAY, false),
            (0, false),
        ] {
            assert_eq!(app.counts(now), counts, "{}", now - begun);
            assert_eq!(app.show(Some(Role::Viewer), now).now.is_some(), counts);
        }
    }
}
