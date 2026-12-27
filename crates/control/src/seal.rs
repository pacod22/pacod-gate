//! A small secret in a file that only somebody with the passphrase can open.

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};

use crate::login::{is_passphrase, key_of, random};

/// Memory in KB and rounds of Argon2id, as for a backup.
const COST: (u32, u32) = (64 << 10, 3);
/// Memory, rounds, salt.
const HEAD: usize = 4 + 4 + 16;

fn key(passphrase: &str, salt: &[u8], (memory, rounds): (u32, u32)) -> Result<LessSafeKey, String> {
    let key = key_of(passphrase, salt, memory, rounds)?;
    UnboundKey::new(&CHACHA20_POLY1305, &key).map(LessSafeKey::new).map_err(|_| "this key is not possible".into())
}

/// The salt is new each time, so a key is used only once.
fn nonce() -> Nonce {
    Nonce::assume_unique_for_key([0; NONCE_LEN])
}

/// Seals it. `purpose` is the first line of the file, and part of what is sealed.
pub fn seal(purpose: &str, passphrase: &str, secret: &[u8]) -> Result<Vec<u8>, String> {
    is_passphrase(passphrase)?;
    seal_with(COST, purpose, passphrase, secret)
}

fn seal_with(cost: (u32, u32), purpose: &str, passphrase: &str, secret: &[u8]) -> Result<Vec<u8>, String> {
    let salt = random::<16>()?;
    let mut head = [purpose.as_bytes(), b"\n"].concat();
    head.extend(cost.0.to_be_bytes());
    head.extend(cost.1.to_be_bytes());
    head.extend(salt);
    let mut sealed = secret.to_vec();
    let done = key(passphrase, &salt, cost)?.seal_in_place_append_tag(nonce(), Aad::from(&head), &mut sealed);
    done.map_err(|_| "it cannot be sealed")?;
    Ok([head, sealed].concat())
}

/// Opens it again.
pub fn unseal(purpose: &str, passphrase: &str, content: &[u8]) -> Result<Vec<u8>, String> {
    let start = purpose.len() + 1;
    let rest = content.strip_prefix(purpose.as_bytes()).and_then(|rest| rest.strip_prefix(b"\n"));
    let rest = rest.filter(|rest| rest.len() >= HEAD).ok_or_else(|| format!("this is not a {purpose}"))?;
    let number = |at: usize| u32::from_be_bytes([rest[at], rest[at + 1], rest[at + 2], rest[at + 3]]);
    let (head, sealed) = content.split_at(start + HEAD);
    let mut sealed = sealed.to_vec();
    let key = key(passphrase, &rest[8..HEAD], (number(0), number(4)))?;
    let opened = key.open_in_place(nonce(), Aad::from(head), &mut sealed);
    Ok(opened.map_err(|_| "the passphrase is wrong, or the file is damaged")?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_passphrase_opens_it() {
        let sealed = seal("test", "a long passphrase", b"secret").expect("sealed");
        assert_eq!(unseal("test", "a long passphrase", &sealed).as_deref(), Ok(&b"secret"[..]));
        assert!(!sealed.windows(6).any(|part| part == b"secret"));
        assert!(unseal("test", "another passphrase", &sealed).is_err());
        assert!(unseal("other", "a long passphrase", &sealed).is_err());
        assert!(seal("test", "short", b"secret").is_err());
        // Quickly, because it is opened a hundred times.
        let sealed = seal_with((8, 1), "test", "a long passphrase", b"secret").expect("sealed");
        assert!(unseal("test", "a long passphrase", &sealed).is_ok());
        // The numbers for the passphrase too: whoever changes them gets another key, or an error.
        for place in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[place] ^= if (5..13).contains(&place) { 2 } else { 1 };
            assert!(unseal("test", "a long passphrase", &changed).is_err(), "byte {place}");
        }
        for length in 0..sealed.len() {
            assert!(unseal("test", "a long passphrase", &sealed[..length]).is_err());
        }
    }
}
