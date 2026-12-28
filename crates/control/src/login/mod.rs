//! Who is asking, and what they may do.
//!
//! There is no default password. The local command line makes a code that counts once and for a short
//! time. With it, the user chooses a password in the browser and sets up the second factor.

mod apps;
mod limit;
mod secret;
mod users;

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use pacod_gate_config::Oidc;
use serde::{Deserialize, Serialize};

use apps::App;
pub(crate) use apps::LONGEST_DAYS;
pub use apps::{AppPassword, NewAppPassword};
use limit::Limit;
pub(crate) use limit::network;
use secret::{Password, Totp, equal, hash_of};
pub(crate) use secret::{hex, is_passphrase, key_of, random, unhex};
pub use users::Role;
use users::{Link, Table, is_name};
pub(crate) use users::{User, are_users};

use crate::audit::{Action, Actor, Audit, Change};
use crate::oidc::{Endpoints, Exchange, Identity, base64};
use crate::update::now;

/// Seconds until a session ends without being used, and in any case.
const IDLE: i64 = 30 * 60;
const LONGEST: i64 = 12 * 3600;
/// For this many seconds after a login, users may be changed too.
const RECENT: i64 = 5 * 60;
/// Sessions of one user, and of all.
const EACH: usize = 10;
const SESSIONS: usize = 200;
/// Seconds for which a code counts, and how many there can be.
const CODE: i64 = 15 * 60;
const CODES: usize = 20;
/// Seconds for a login at the provider, and how many there can be: from one network, and in total.
const FLOW: i64 = 10 * 60;
const FLOWS_EACH: usize = 5;
const FLOWS: usize = 200;

/// SHA-256 of a certificate, as browsers show it.
pub fn fingerprint(certificate: &[u8]) -> String {
    let hash = ring::digest::digest(&ring::digest::SHA256, certificate);
    let bytes: Vec<String> = hash.as_ref().iter().map(|byte| format!("{byte:02X}")).collect();
    bytes.join(":")
}

/// Who carries out a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Caller {
    /// Somebody on this machine with access to the socket of `control`, which is the administrator.
    Local {
        /// The number of the user in the system.
        uid: u32,
    },
    /// Somebody who has logged in.
    User {
        /// The name.
        name: String,
        /// What this user may do.
        role: Role,
        /// The login was a moment ago.
        recent: bool,
    },
    /// A program with an app password.
    App {
        /// The name of the password.
        name: String,
        /// What it may do at this moment.
        role: Role,
    },
}

impl From<&Caller> for Actor {
    fn from(caller: &Caller) -> Actor {
        match caller {
            Caller::Local { uid } => Actor::Local { uid: *uid },
            Caller::User { name, .. } => Actor::User { name: name.clone() },
            Caller::App { name, .. } => Actor::App { name: name.clone() },
        }
    }
}

/// What somebody shows with a request.
#[derive(Clone)]
pub(crate) enum Proof {
    /// The secret in the cookie of a session.
    Session(String),
    /// An app password.
    App(String),
}

/// Why somebody is not let in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// User, password or code is wrong. Which one is nobody's business.
    Wrong,
    /// Too many attempts; the seconds until the next one.
    Wait(i64),
    /// Something else, which helps nobody to guess.
    Because(String),
}

/// What the browser gets to set up the second factor.
#[derive(Debug, Serialize)]
pub(crate) struct Invitation {
    pub user: String,
    pub role: Role,
    /// The secret for the app.
    pub secret: String,
}

/// Somebody who can log in, without secrets.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Account {
    /// The name.
    pub name: String,
    /// What this user may do.
    pub role: Role,
    /// Whether password and second factor are set up.
    pub ready: bool,
    /// Whether single sign-on works for this user.
    pub linked: bool,
}

#[derive(Debug)]
struct Session {
    user: String,
    generation: u64,
    begun: i64,
    used: i64,
    /// When this person last proved who they are. Unknown after some logins at a provider.
    confirmed: Option<i64>,
    /// Begun with single sign-on.
    provider: bool,
}

/// A login that goes on at the provider.
struct Flow {
    /// Hash of the cookie that ties it to one browser.
    browser: [u8; 32],
    state: [u8; 32],
    /// The network it was started from.
    source: IpAddr,
    until: i64,
    /// The code from the command line, if the account shall be linked to a user.
    code: Option<String>,
    exchange: Exchange,
}

/// What the browser takes to the provider.
pub(crate) struct Started {
    /// The secret for the cookie.
    pub browser: String,
    pub state: String,
    pub nonce: String,
    /// The hash of the secret with which this gateway proves later that it began the login.
    pub challenge: String,
}

/// What comes back from the provider.
pub(crate) struct Returned {
    code: Option<String>,
    pub exchange: Exchange,
}

struct Code {
    hash: [u8; 32],
    user: String,
    role: Role,
    until: i64,
    totp: Totp,
}

struct Inner {
    users: Table<User>,
    apps: Table<App>,
    /// By the hash of the secret in the cookie.
    sessions: HashMap<[u8; 32], Session>,
    limit: Limit,
    codes: Vec<Code>,
    flows: Vec<Flow>,
    provider: Option<Oidc>,
}

/// Users, sessions and codes.
pub(crate) struct Logins {
    inner: Mutex<Inner>,
    start: Instant,
}

impl std::fmt::Debug for Logins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Logins").finish_non_exhaustive()
    }
}

impl Logins {
    /// Reads the users in this directory.
    pub(crate) fn open(directory: &Path, audit: Audit) -> Result<Logins, String> {
        let users = Table::load(directory, "users.json", audit.clone())?;
        let apps = Table::load(directory, "apps.json", audit)?;
        let inner = Inner {
            users,
            apps,
            sessions: HashMap::new(),
            limit: Limit::default(),
            codes: Vec::new(),
            flows: Vec::new(),
            provider: None,
        };
        Ok(Logins { inner: Mutex::new(inner), start: Instant::now() })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Seconds of a clock that nobody can set.
    fn clock(&self) -> i64 {
        self.start.elapsed().as_secs() as i64
    }

    /// Makes a code with which this user can choose a new password. A new user is stored only then;
    /// for a known one, another role counts at once and ends all sessions.
    pub(crate) fn invite(&self, by: &Actor, name: &str, role: Option<Role>) -> Result<String, String> {
        if !is_name(name) {
            return Err("a name consists of 1 to 64 of the characters a-z, 0-9, . - _ and @".into());
        }
        if role == Some(Role::Instance) {
            return Err("this role is only for app passwords".into());
        }
        let clock = self.clock();
        let mut inner = self.lock();
        let role = match (role, inner.users.get(name)) {
            (Some(role), _) => role,
            (None, Some(user)) => user.role,
            (None, None) => return Err(format!("there is no user {name}; for a new one, a role is needed")),
        };
        let (code, totp) = (hex(&random::<16>()?), Totp::new()?);
        inner.codes.retain(|other| other.until > clock && other.user != name);
        if inner.codes.len() >= CODES {
            return Err("there are too many codes that nobody has used".into());
        }
        let old = inner.users.get(name).map(|user| user.role);
        let about = match old {
            None => format!("a code for the new user {name}, role {}", role.word()),
            Some(old) if old == role => format!("a code for user {name}"),
            Some(old) => format!("a code for user {name}, and role {} instead of {}", role.word(), old.word()),
        };
        if old.is_some_and(|old| old != role) {
            inner.users.change(by, about, |list| {
                for user in list.iter_mut().filter(|user| user.name == name) {
                    user.role = role;
                    user.generation += 1;
                }
                Ok(())
            })?;
        } else {
            let change = Change { action: Action::User, about, difference: String::new() };
            inner.users.audit.write(by, change)?;
        }
        let (hash, user, until) = (hash_of(&code), name.into(), clock + CODE);
        inner.codes.push(Code { hash, user, role, until, totp });
        Ok(code)
    }

    /// What belongs to a code. It stays valid.
    pub(crate) fn invitation(&self, source: IpAddr, code: &str) -> Result<Invitation, Refused> {
        let mut inner = self.lock();
        let at = inner.code(source, code, self.clock())?;
        let Code { user, role, totp, .. } = &inner.codes[at];
        Ok(Invitation { user: user.clone(), role: *role, secret: totp.text() })
    }

    /// Uses a code up: sets password and second factor, and begins a session.
    pub(crate) fn accept(&self, source: IpAddr, code: &str, password: &str, totp: &str) -> Result<String, Refused> {
        // Before the slow part, and again after it: the code may have been used in between.
        self.lock().code(source, code, self.clock())?;
        let password = Password::new(password).map_err(Refused::Because)?;
        let mut inner = self.lock();
        let at = inner.code(source, code, self.clock())?;
        if !inner.codes[at].totp.uses(totp, now()) {
            return Err(Refused::Because("the code of the app is wrong; is the clock of this gateway right?".into()));
        }
        let Code { user: name, role, totp, .. } = inner.codes.remove(at);
        let change = |list: &mut Vec<User>| {
            let generation = list.iter().find(|user| user.name == name).map_or(1, |user| user.generation + 1);
            list.retain(|user| user.name != name);
            let (password, totp) = (Some(password), Some(totp));
            // Without the link: whoever needs a new password may have lost the other account too.
            list.push(User { name: name.clone(), role, password, totp, link: None, generation });
            Ok(())
        };
        let about = match inner.users.get(&name) {
            None => format!("new user {name}, role {}, with password and second factor", role.word()),
            Some(User { link: Some(_), .. }) => {
                format!("new password and second factor for user {name}; single sign-on does not work any more")
            }
            Some(_) => format!("new password and second factor for user {name}"),
        };
        let by = Actor::User { name: name.clone() };
        inner.users.change(&by, about, change).map_err(Refused::Because)?;
        inner.begin(&name, self.clock()).map_err(Refused::Because)
    }

    /// Checks name, password and the code of the app. Returns the secret for the cookie.
    pub(crate) fn login(&self, source: IpAddr, name: &str, password: &str, code: &str) -> Result<String, Refused> {
        let clock = self.clock();
        let (stored, generation) = {
            let mut inner = self.lock();
            // What cannot be a name counts only for its source.
            let possible = Some(name).filter(|name| is_name(name));
            if let Some(wait) = inner.limit.wait(source, possible, clock) {
                return Err(Refused::Wait(wait));
            }
            inner.limit.begin(source, possible, clock);
            let user = inner.users.get(name);
            let stored = user.and_then(|user| user.password.clone()).unwrap_or_else(Password::none);
            (stored, user.map(|user| user.generation))
        };
        // Without the lock: this is slow on purpose. The same work for users that do not exist.
        if password.len() > secret::LONGEST || !stored.fits(password) {
            return Err(Refused::Wrong);
        }
        let mut inner = self.lock();
        let right = inner.users.note(|list| {
            let user = list.iter_mut().find(|user| user.name == name && Some(user.generation) == generation);
            let totp = user.and_then(|user| user.totp.as_mut()).ok_or("")?;
            // Written down, so that a code does not count again after a restart.
            if totp.uses(code, now()) { Ok(()) } else { Err(String::new()) }
        });
        match right {
            Ok(()) => {
                inner.limit.succeeded(source, name);
                inner.begin(name, self.clock()).map_err(Refused::Because)
            }
            Err(problem) if problem.is_empty() => Err(Refused::Wrong),
            Err(problem) => Err(Refused::Because(problem)),
        }
    }

    /// Who has this secret in the cookie. `used` says whether a person has done something: a page that
    /// asks by itself does not keep a session alive.
    pub(crate) fn session(&self, secret: &str, used: bool) -> Option<Caller> {
        let clock = self.clock();
        let mut inner = self.lock();
        inner.clean(clock);
        let Inner { users, sessions, .. } = &mut *inner;
        let session = sessions.get_mut(&hash_of(secret))?;
        if used {
            session.used = clock;
        }
        let user = users.get(&session.user)?;
        Some(Caller::User {
            name: user.name.clone(),
            role: user.role,
            recent: session.confirmed.is_some_and(|time| clock - time < RECENT),
        })
    }

    /// Whether a session still exists, or an app password still counts. Is no use of the session.
    pub(crate) fn is_valid(&self, proof: &Proof) -> bool {
        let mut inner = self.lock();
        match proof {
            Proof::Session(secret) => {
                inner.clean(self.clock());
                inner.sessions.contains_key(&hash_of(secret))
            }
            Proof::App(password) => inner.app(password, now()).is_some(),
        }
    }

    /// Which program has this app password. Wrong ones are not counted: nobody can guess 256 random
    /// bits, and a forgotten program with an old one must not lock out the people at its address.
    pub(crate) fn app(&self, password: &str) -> Option<Caller> {
        self.lock().app(password, now())
    }

    /// Makes an app password, which is shown only now.
    pub(crate) fn add_app(&self, by: &Actor, name: &str, role: Role, days: u32) -> Result<NewAppPassword, String> {
        if !is_name(name) {
            return Err("a name consists of 1 to 64 of the characters a-z, 0-9, . - _ and @".into());
        }
        if !(1..=LONGEST_DAYS).contains(&days) {
            return Err(format!("an app password counts for 1 to {LONGEST_DAYS} days"));
        }
        let mut inner = self.lock();
        if inner.apps.get(name).is_some() {
            return Err(format!("there is already an app password {name}; remove it first"));
        }
        let owner = match by {
            Actor::User { name } => Some(name.clone()),
            _ => None,
        };
        let (password, app) = App::new(name, role, days, owner, now())?;
        let shown = NewAppPassword { password, until: app.until };
        let about = format!("new app password {name}, role {}, for {days} days", role.word());
        inner.apps.change(by, about, |list| {
            list.push(app);
            Ok(())
        })?;
        Ok(shown)
    }

    pub(crate) fn apps(&self) -> Vec<AppPassword> {
        let inner = self.lock();
        inner.apps.list.iter().map(|app| app.show(inner.role_of(app), now())).collect()
    }

    /// From the next request on, it counts no more. Running answers end too.
    pub(crate) fn remove_app(&self, by: &Actor, name: &str) -> Result<(), String> {
        self.lock().apps.change(by, format!("app password {name} was removed"), |list| {
            list.retain(|app| app.name != name);
            Ok(())
        })
    }

    /// Notes the provider of single sign-on. With another one, or other settings, all sessions that it
    /// has vouched for end.
    pub(crate) fn use_provider(&self, provider: Option<&Oidc>) {
        let mut inner = self.lock();
        if inner.provider.as_ref() != provider {
            inner.provider = provider.cloned();
            inner.flows.clear();
            inner.sessions.retain(|_, session| !session.provider);
        }
    }

    /// Begins a login at the provider.
    pub(crate) fn start(
        &self,
        source: IpAddr,
        code: Option<String>,
        redirect: String,
        endpoints: Endpoints,
    ) -> Result<Started, Refused> {
        let because = Refused::Because;
        if let Some(code) = &code {
            self.invitation(source, code)?;
        }
        let (clock, source) = (self.clock(), network(source));
        let secret = || Ok::<_, Refused>(hex(&random::<32>().map_err(because)?));
        let (browser, state, nonce, verifier) = (secret()?, secret()?, secret()?, secret()?);
        let challenge = base64(&hash_of(&verifier), true);
        let mut inner = self.lock();
        inner.flows.retain(|flow| flow.until > clock);
        if inner.flows.iter().filter(|flow| flow.source == source).count() >= FLOWS_EACH
            && let Some(oldest) = inner.flows.iter().position(|flow| flow.source == source)
        {
            inner.flows.remove(oldest);
        }
        if inner.flows.len() >= FLOWS {
            return Err(because("too many logins at the provider have begun".into()));
        }
        let exchange = Exchange { endpoints, code: String::new(), verifier, nonce: nonce.clone(), redirect };
        let (hashes, until) = ((hash_of(&browser), hash_of(&state)), clock + FLOW);
        inner.flows.push(Flow { browser: hashes.0, state: hashes.1, source, until, code, exchange });
        Ok(Started { browser, state, nonce, challenge })
    }

    /// Finds the login that comes back from the provider with this code. It counts once.
    pub(crate) fn returned(&self, browser: &str, state: &str, code: String) -> Option<Returned> {
        let clock = self.clock();
        let mut inner = self.lock();
        inner.flows.retain(|flow| flow.until > clock);
        let hashes = (hash_of(browser), hash_of(state));
        let at = inner.flows.iter().position(|flow| (flow.browser, flow.state) == hashes)?;
        let flow = inner.flows.remove(at);
        Some(Returned { code: flow.code, exchange: Exchange { code, ..flow.exchange } })
    }

    /// Begins a session for the user to whom an account at the provider belongs. With a code from the
    /// command line, the account is linked to the user of the code first.
    pub(crate) fn enter(
        &self,
        source: IpAddr,
        provider: &Oidc,
        returned: &Returned,
        identity: Identity,
    ) -> Result<String, Refused> {
        let clock = self.clock();
        let link = Link { issuer: provider.issuer.clone(), subject: identity.subject };
        let mut inner = self.lock();
        // The settings may have changed while the provider was asked.
        if inner.provider.as_ref() != Some(provider) {
            return Err(Refused::Because("single sign-on has other settings now; begin again".into()));
        }
        let owner =
            inner.users.list.iter().find(|user| user.link.as_ref() == Some(&link)).map(|user| user.name.clone());
        let name = match (&returned.code, owner) {
            (None, Some(owner)) => owner,
            (None, None) => {
                let what = "this account belongs to no user here; an administrator can make a code for it";
                return Err(Refused::Because(what.into()));
            }
            (Some(code), owner) => {
                let at = inner.code(source, code, clock)?;
                let (name, role) = (inner.codes[at].user.clone(), inner.codes[at].role);
                if owner.is_some_and(|owner| owner != name) {
                    return Err(Refused::Because("this account already belongs to another user".into()));
                }
                let change = |list: &mut Vec<User>| {
                    if !list.iter().any(|user| user.name == name) {
                        let name = name.clone();
                        list.push(User { name, role, password: None, totp: None, link: None, generation: 0 });
                    }
                    for user in list.iter_mut().filter(|user| user.name == name) {
                        user.link = Some(link.clone());
                        user.generation += 1;
                    }
                    Ok(())
                };
                let about = match inner.users.get(&name) {
                    None => format!("new user {name}, role {}, with single sign-on", role.word()),
                    Some(_) => format!("single sign-on for user {name}"),
                };
                let about = format!("{about}: account {} at {}", link.subject, link.issuer);
                let by = Actor::User { name: name.clone() };
                inner.users.change(&by, about, change).map_err(Refused::Because)?;
                inner.codes.remove(at);
                name
            }
        };
        let confirmed = identity.confirmed.map(|time| clock - (now() - time).max(0));
        inner.begin_with(&name, clock, confirmed, true).map_err(Refused::Because)
    }

    /// Ends a session.
    pub(crate) fn logout(&self, secret: &str) {
        self.lock().sessions.remove(&hash_of(secret));
    }

    pub(crate) fn accounts(&self) -> Vec<Account> {
        let account = |user: &User| Account {
            name: user.name.clone(),
            role: user.role,
            ready: user.password.is_some() && user.totp.is_some(),
            linked: user.link.is_some(),
        };
        self.lock().users.list.iter().map(account).collect()
    }

    /// The users as they are stored, for a backup.
    pub(crate) fn export(&self) -> Vec<User> {
        self.lock().users.list.clone()
    }

    /// Replaces all users by those of a backup. Every session and code ends. So do the app passwords that
    /// belong to users: nobody knows whether the user of the same name is still the same person.
    pub(crate) fn replace(&self, by: &Actor, mut new: Vec<User>) -> Result<(), String> {
        let mut inner = self.lock();
        for user in &mut new {
            let Some(old) = inner.users.get(&user.name) else { continue };
            // Nothing from before counts again: neither a session nor a code of the app.
            user.generation = user.generation.max(old.generation) + 1;
            if let (Some(totp), Some(old)) = (&mut user.totp, &old.totp) {
                totp.continues(old);
            }
        }
        if inner.apps.list.iter().any(|app| app.owner.is_some()) {
            let about = "the app passwords of all users were removed, because the users come from a backup".into();
            inner.apps.change(by, about, |list| {
                list.retain(|app| app.owner.is_none());
                Ok(())
            })?;
        }
        let names: Vec<&str> = new.iter().map(|user| &*user.name).collect();
        let about = match &names[..] {
            [] => "no users any more, as in the backup".into(),
            names => format!("all users come from a backup: {}", names.join(", ")),
        };
        inner.users.change(by, about, |list| {
            *list = new;
            Ok(())
        })?;
        inner.sessions.clear();
        inner.codes.clear();
        inner.flows.clear();
        Ok(())
    }

    /// Removes a user with all sessions, codes and app passwords.
    pub(crate) fn remove(&self, by: &Actor, name: &str) -> Result<(), String> {
        let mut inner = self.lock();
        let role = inner.users.get(name).map(|user| user.role).ok_or_else(|| format!("there is no user {name}"))?;
        // First, so that they never belong to a later user with the same name.
        let own: Vec<String> =
            inner.apps.list.iter().filter(|app| app.is_of(name)).map(|app| app.name.clone()).collect();
        if !own.is_empty() {
            let about = format!("app passwords of user {name} were removed: {}", own.join(", "));
            inner.apps.change(by, about, |list| {
                list.retain(|app| !app.is_of(name));
                Ok(())
            })?;
        }
        inner.users.change(by, format!("user {name} with the role {} was removed", role.word()), |list| {
            list.retain(|user| user.name != name);
            Ok(())
        })?;
        inner.codes.retain(|code| code.user != name);
        inner.sessions.retain(|_, session| session.user != name);
        Ok(())
    }
}

impl Inner {
    /// What an app password may do: never more than the user who has made it. `None` if that one is gone.
    fn role_of(&self, app: &App) -> Option<Role> {
        match &app.owner {
            Some(owner) => self.users.get(owner).map(|user| user.role.min(app.role)),
            None => Some(app.role),
        }
    }

    fn app(&self, password: &str, now: i64) -> Option<Caller> {
        let app = self.apps.list.iter().find(|app| app.fits(password))?;
        let role = self.role_of(app).filter(|_| app.counts(now))?;
        Some(Caller::App { name: app.name.clone(), role })
    }

    /// Finds a code. Whoever tries codes is slowed down like for passwords, but nobody else is: codes
    /// are too long to be guessed from many addresses.
    fn code(&mut self, source: IpAddr, code: &str, clock: i64) -> Result<usize, Refused> {
        if let Some(wait) = self.limit.wait(source, None, clock) {
            return Err(Refused::Wait(wait));
        }
        self.codes.retain(|code| code.until > clock);
        let hash = hash_of(code);
        let found = self.codes.iter().position(|code| equal(&code.hash, &hash));
        found.ok_or_else(|| {
            self.limit.begin(source, None, clock);
            Refused::Wrong
        })
    }

    /// A session after password and second factor.
    fn begin(&mut self, name: &str, clock: i64) -> Result<String, String> {
        self.begin_with(name, clock, Some(clock), false)
    }

    fn begin_with(&mut self, name: &str, clock: i64, confirmed: Option<i64>, provider: bool) -> Result<String, String> {
        self.clean(clock);
        let user = self.users.get(name).ok_or("the user does not exist any more")?;
        let session =
            Session { user: name.into(), generation: user.generation, begun: clock, used: clock, confirmed, provider };
        // The one that was not used for the longest time makes room.
        let of_user = self.sessions.values().filter(|session| session.user == name).count();
        if of_user >= EACH || self.sessions.len() >= SESSIONS {
            let candidates = self.sessions.iter().filter(|(_, session)| of_user < EACH || session.user == name);
            if let Some(oldest) = candidates.min_by_key(|(_, session)| session.used).map(|(hash, _)| *hash) {
                self.sessions.remove(&oldest);
            }
        }
        let secret = hex(&random::<32>()?);
        self.sessions.insert(hash_of(&secret), session);
        Ok(secret)
    }

    /// Ends sessions that are too old, or whose user has changed.
    fn clean(&mut self, clock: i64) {
        let users = &self.users;
        self.sessions.retain(|_, session| {
            clock - session.used < IDLE
                && clock - session.begun < LONGEST
                && users.get(&session.user).is_some_and(|user| user.generation == session.generation)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: Actor = Actor::Local { uid: 0 };
    const ONE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
    const OTHER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2));

    fn logins(name: &str) -> (Logins, std::path::PathBuf) {
        let place = std::env::temp_dir().join(format!("pacod-gate-login-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&place);
        std::fs::create_dir_all(&place).expect("a directory");
        (Logins::open(&place, Audit::new(&place)).expect("no users"), place)
    }

    /// Chooses a password with a code. Returns the cookie.
    fn set_up(logins: &Logins, name: &str, role: Role) -> String {
        let code = logins.invite(&LOCAL, name, Some(role)).expect("a code");
        let totp = {
            let inner = logins.lock();
            let totp = &inner.codes.iter().find(|code| code.user == name).expect("stored").totp;
            totp.code(now().div_euclid(30))
        };
        logins.accept(ONE, &code, "a long password", &totp).expect("a session")
    }

    #[test]
    fn strangers_cannot_block_the_first_setup() {
        let (logins, place) = logins("block");
        let code = logins.invite(&LOCAL, "a", Some(Role::Administrator)).expect("a code");
        for _ in 0..10 {
            let _ = logins.login(ONE, "NOT A NAME", "x", "0");
            let _ = logins.invitation(ONE, "wrong");
        }
        assert!(matches!(logins.invitation(ONE, &code), Err(Refused::Wait(_))));
        assert!(logins.invitation(OTHER, &code).is_ok());
        let _ = std::fs::remove_dir_all(place);
    }

    #[test]
    fn sessions_end_with_time_and_with_each_change_of_the_user() {
        let (logins, place) = logins("end");
        let session = set_up(&logins, "a", Role::Administrator);
        assert!(logins.is_valid(&Proof::Session(session.clone())) && !logins.is_valid(&Proof::Session("x".into())));
        // Another role counts at once.
        logins.invite(&LOCAL, "a", Some(Role::Viewer)).expect("a code");
        assert!(!logins.is_valid(&Proof::Session(session.clone())));
        assert_eq!(logins.accounts()[0].role, Role::Viewer);
        let session = set_up(&logins, "a", Role::Viewer);
        // A new code alone changes nothing: it could be a mistake.
        logins.invite(&LOCAL, "a", None).expect("a code");
        assert!(logins.is_valid(&Proof::Session(session.clone())));
        let change = |begun, used| {
            for session in logins.lock().sessions.values_mut() {
                (session.begun, session.used, session.confirmed) = (begun, used, Some(begun));
            }
        };
        change(-LONGEST + 60, 0);
        assert!(matches!(logins.session(&session, true), Some(Caller::User { recent: false, .. })));
        // Asking by itself does not count as use.
        change(0, -IDLE + 60);
        assert!(logins.session(&session, false).is_some());
        assert_eq!(logins.lock().sessions.values().next().expect("one").used, -IDLE + 60);
        assert!(logins.session(&session, true).is_some());
        assert!(logins.lock().sessions.values().next().expect("one").used >= 0);
        change(-LONGEST, 0);
        assert!(!logins.is_valid(&Proof::Session(session.clone())));
        let session = set_up(&logins, "a", Role::Viewer);
        change(0, -IDLE);
        assert!(!logins.is_valid(&Proof::Session(session.clone())));
        let session = set_up(&logins, "a", Role::Viewer);
        logins.remove(&LOCAL, "a").expect("removed");
        assert!(!logins.is_valid(&Proof::Session(session.clone())) && logins.accounts().is_empty());
        let _ = std::fs::remove_dir_all(place);
    }

    #[test]
    fn a_damaged_file_does_not_let_anybody_in() {
        let (_, place) = logins("damaged");
        std::fs::write(place.join("users.json"), "[{").expect("written");
        assert!(Logins::open(&place, Audit::new(&place)).is_err());
        let _ = std::fs::remove_dir_all(place);
    }
}
