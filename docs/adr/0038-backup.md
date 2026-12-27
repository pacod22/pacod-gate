# 0038: Backup and restore

27 December 2026. Accepted. Needs a human review (CLAUDE.md: login), above all `crates/control/src/backup/` and the change of `Logins`.

## Decision

1. A backup is one encrypted file with the active configuration, the copies of its lists, and the users. The lists are part of it because another day would give other lists, and so other decisions.
2. Not in it: private keys and certificates, files with secrets of other services, app passwords, the query log, the audit log, the overview of devices, and the approval of firewall rules. App passwords are missing on purpose: an old backup would bring back those that somebody has ended. Leases follow in phase 7.
3. Format 1: a head with the format, the cost of the passphrase and a random salt; then blocks of 64 KB, each sealed with ChaCha20-Poly1305 (`ring`). The key comes from the passphrase through Argon2id (64 MB, 3 rounds). Every file has its own key. Each block is sealed with the head, its number, and a mark on the last one, so nobody can change, shorten, extend or reorder the file unnoticed. A file cannot ask for more than 76 MB and 10 rounds.
4. There is no compression: it would need another dependency.
5. A passphrase has 12 characters or more. It is never part of an address, a command line or a log. The command line asks for it without showing it (with `stty`, so that no unsafe code is needed), or reads it from a file or from standard input. Over the API, it is the first line of the body.
6. The command line reads each new backup again before it says that it is complete. If an answer of the API breaks off in the middle, the connection breaks too, so half a file never looks like a whole one.
7. A restore reads and checks everything before anything changes: configuration, names of lists, users. Nothing is loaded from the network. If the DNS process refuses the version, configuration, lists and users are those of before.
8. The users are replaced last. All sessions, codes and logins that have begun end, also the session of whoever restores. App passwords of users end too, because nobody knows whether a user of the same name is still the same person; those from the command line stay. A code of the second factor that was used before does not count again.
9. Both need an administrator with a login not older than 5 minutes, or the command line; never an app password. Both are in the audit log.
10. The process has only one copy of the users now (`Service::logins`). Before, a restore could have been overwritten by an old copy in memory.

## Limits

- After a way back to an earlier version, the lists can be newer than the active version. The backup contains the newer ones, and the command line says so.
- If the power fails between the lists and the new version, the lists are those of the backup, and the configuration is the one of before. The next planned update loads them again.
- The restored system makes a new certificate for the API, with another fingerprint.
- Addresses to listen on come from the backup. If the new machine has others, change them with `apply`.
- Whoever has the file can try passphrases without limit. Only a long one protects it.
