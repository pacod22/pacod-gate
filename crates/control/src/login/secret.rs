//! Random values, passwords and one-time codes. Everything secret comes from `ring`.

use std::sync::{Mutex, PoisonError};

use argon2::{Algorithm, Argon2, Params, Version};
use ring::rand::{SecureRandom, SystemRandom};
use ring::{digest, hmac};
use serde::{Deserialize, Serialize};

/// Memory in KB, rounds and lanes of Argon2id, as OWASP recommends.
const MEMORY: u32 = 19 << 10;
const ROUNDS: u32 = 2;
const LANES: u32 = 1;
/// Longest password in bytes. The shortest is in characters.
pub(crate) const LONGEST: usize = 256;
pub(crate) const SHORTEST: usize = 12;
/// Length of a step of one-time codes in seconds.
const STEP: i64 = 30;

/// Random bytes. An error means that the system has none, and then nothing may go on.
pub(crate) fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    SystemRandom::new().fill(&mut bytes).map_err(|_| "the system gives no random numbers")?;
    Ok(bytes)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok()).collect()
}

/// Of something random and long, so a fast hash is enough.
pub(crate) fn hash_of(secret: &str) -> [u8; 32] {
    let mut hash = [0; 32];
    hash.copy_from_slice(digest::digest(&digest::SHA256, secret.as_bytes()).as_ref());
    hash
}

/// Takes the same time wherever the first difference is.
pub(crate) fn equal(one: &[u8], other: &[u8]) -> bool {
    #[expect(deprecated, reason = "ring offers no other comparison of plain bytes")]
    ring::constant_time::verify_slices_are_equal(one, other).is_ok()
}

/// A stored password. The numbers are stored too, so that they can grow later.
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) struct Password {
    salt: String,
    hash: String,
    memory: u32,
    rounds: u32,
    lanes: u32,
}

/// One calculation at a time: strangers can start them, and each needs 19 MB.
static ONE: Mutex<()> = Mutex::new(());

impl Password {
    pub(crate) fn new(password: &str) -> Result<Password, String> {
        if password.chars().count() < SHORTEST || password.len() > LONGEST {
            return Err(format!("a password must have {SHORTEST} characters or more, and at most {LONGEST} bytes"));
        }
        let salt = random::<16>()?;
        let hash = calculate(password, &salt, (MEMORY, ROUNDS, LANES))?;
        Ok(Password { salt: hex(&salt), hash: hex(&hash), memory: MEMORY, rounds: ROUNDS, lanes: LANES })
    }

    /// One that no password fits, for the same work when a user does not exist.
    pub(crate) fn none() -> Password {
        Password { salt: "00".repeat(16), hash: String::new(), memory: MEMORY, rounds: ROUNDS, lanes: LANES }
    }

    pub(crate) fn fits(&self, password: &str) -> bool {
        let salt = unhex(&self.salt).unwrap_or_default();
        let hash = calculate(password, &salt, (self.memory, self.rounds, self.lanes));
        matches!((hash, unhex(&self.hash)), (Ok(hash), Some(expected)) if equal(&hash, &expected))
    }
}

/// Whether somebody may protect a backup with this.
pub(crate) fn is_passphrase(text: &str) -> Result<(), String> {
    if text.chars().count() < SHORTEST || text.len() > LONGEST {
        return Err(format!("a passphrase must have {SHORTEST} characters or more, and at most {LONGEST} bytes"));
    }
    Ok(())
}

/// A key from a passphrase. The numbers may come from a file that somebody else has made.
pub(crate) fn key_of(passphrase: &str, salt: &[u8], memory: u32, rounds: u32) -> Result<[u8; 32], String> {
    if !(8..=4 * MEMORY).contains(&memory) || !(1..=10).contains(&rounds) {
        return Err("the numbers for the passphrase are not possible".into());
    }
    calculate(passphrase, salt, (memory, rounds, 1))
}

fn calculate(password: &str, salt: &[u8], (memory, rounds, lanes): (u32, u32, u32)) -> Result<[u8; 32], String> {
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    let mut hash = [0; 32];
    // A damaged file must not ask for all memory.
    let params = Params::new(memory.min(4 * MEMORY), rounds.min(10), lanes.min(4), Some(hash.len()));
    let params = params.map_err(|error| error.to_string())?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon.hash_password_into(password.as_bytes(), salt, &mut hash).map_err(|error| error.to_string())?;
    Ok(hash)
}

/// The secret behind one-time codes (RFC 6238, with SHA-1 and six digits, as all apps know it).
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) struct Totp {
    secret: String,
    /// The last step that was used. No code counts twice.
    last: i64,
}

impl Totp {
    pub(crate) fn new() -> Result<Totp, String> {
        Ok(Totp { secret: hex(&random::<20>()?), last: 0 })
    }

    /// The form that apps read.
    pub(crate) fn text(&self) -> String {
        const LETTERS: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let bytes = unhex(&self.secret).unwrap_or_default();
        let letter = |part: &[u8]| {
            let number = part.iter().fold(0u64, |number, byte| number << 8 | u64::from(*byte));
            (0..8).rev().map(move |at| char::from(LETTERS[(number >> (5 * at)) as usize % 32])).collect::<String>()
        };
        bytes.as_chunks::<5>().0.iter().map(|part| letter(part)).collect()
    }

    /// Codes that were used before the secret came back from a backup do not count again.
    pub(crate) fn continues(&mut self, old: &Totp) {
        if self.secret == old.secret {
            self.last = self.last.max(old.last);
        }
    }

    /// Whether the code is right at this moment, in seconds since 1970. If so, it is used up.
    pub(crate) fn uses(&mut self, code: &str, now: i64) -> bool {
        let step = now.div_euclid(STEP);
        // One step earlier and later, because clocks differ.
        let found =
            (step - 1..=step + 1).find(|step| *step > self.last && equal(self.code(*step).as_bytes(), code.as_bytes()));
        if let Some(step) = found {
            self.last = step;
        }
        found.is_some()
    }

    pub(crate) fn code(&self, step: i64) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &unhex(&self.secret).unwrap_or_default());
        let sign = hmac::sign(&key, &step.to_be_bytes());
        let sign = sign.as_ref();
        let at = usize::from(sign[19] & 15);
        let number = u32::from_be_bytes([sign[at], sign[at + 1], sign[at + 2], sign[at + 3]]) & 0x7fff_ffff;
        format!("{:06}", number % 1_000_000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords() {
        let password = Password::new("correct horse battery").expect("possible");
        assert!(password.fits("correct horse battery"));
        assert!(!password.fits("correct horse batterz") && !password.fits(""));
        assert_ne!(password.salt, Password::new("correct horse battery").expect("possible").salt);
        assert!(Password::new("short").is_err() && Password::new(&"x".repeat(LONGEST + 1)).is_err());
        assert!(!Password::none().fits("") && !Password::none().fits("x"));
    }

    /// The examples of RFC 6238, with the last six digits.
    #[test]
    fn one_time_codes() {
        let mut totp = Totp { secret: hex(b"12345678901234567890"), last: 0 };
        assert_eq!(totp.text(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        for (time, code) in
            [(59, "287082"), (1_111_111_109, "081804"), (1_234_567_890, "005924"), (2_000_000_000, "279037")]
        {
            assert!(!totp.uses("000000", time));
            assert!(totp.uses(code, time), "{code}");
            assert!(!totp.uses(code, time), "a code counts once");
        }
        // An older code than the last one.
        assert!(!totp.uses("005924", 1_234_567_890));
    }
}
