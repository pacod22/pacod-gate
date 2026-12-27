/// Finds what looks like a password or a private key, and returns its line, counted from 1.
///
/// The configuration may be kept in a public place such as Git, so it must hold no secrets.
pub fn contains_secret(text: &str) -> Option<usize> {
    text.lines().position(is_secret).map(|line| line + 1)
}

fn is_secret(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if lower.contains("-----begin") && lower.contains("private key") || lower.contains("$argon2") {
        return true;
    }
    // A comment may speak about passwords.
    let line = lower.trim_start();
    if !line.starts_with('#')
        && let Some((key, value)) = line.split_once('=')
    {
        let key = key.trim().trim_matches(['"', '\'']);
        let word = |word: &str| key.split(['_', '-', '.']).any(|part| part == word);
        let named = ["password", "passwd", "passphrase", "secret", "token", "apikey"].iter().any(|name| word(name));
        let named = named || key.ends_with("private_key") || key.ends_with("api_key");
        // A path to the file with the secret is how it should be.
        let value = value.trim().trim_start_matches(['"', '\'']);
        if named && !value.starts_with('/') {
            return true;
        }
    }
    // https://user:password@host
    lower.match_indices("://").any(|(at, _)| {
        let rest = &lower[at + 3..];
        let end = rest.find(['/', '"', '\'', '?', '#', ' ']).unwrap_or(rest.len());
        rest[..end].contains('@')
    })
}

#[cfg(test)]
mod tests {
    use super::contains_secret;

    #[test]
    fn secrets_are_found() {
        for text in [
            "a = 1\npassword = \"x\"",
            "a = 1\n  api_key='x'",
            "a = 1\n\"client-secret\" = \"x\"",
            "a = 1\nurl = \"https://user:word@lists.example/a.txt\"",
            "a = 1\nx = \"$argon2id$v=19$m=1\"",
            "a = 1\n-----BEGIN PRIVATE KEY-----",
            "a = 1\n# -----BEGIN EC PRIVATE KEY-----",
        ] {
            assert_eq!(contains_secret(text), Some(2), "{text}");
        }
        for text in [
            "secret = \"/etc/pacod-gate/oidc.key\"",
            "# the password stands elsewhere = yes",
            "match = \"||password.example^\"",
            "url = \"https://lists.example/@user/a.txt\"",
            "mac = \"mac:02:00:00:00:00:01\"",
        ] {
            assert_eq!(contains_secret(text), None, "{text}");
        }
    }
}
