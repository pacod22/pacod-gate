# 0011: Dependencies that PLAN.md does not name

27 December 2026. Accepted by the project owner.

## Decision

| Crate | Licence | Reason |
| --- | --- | --- |
| `libc` 0.2 | MIT or Apache-2.0 | System calls, in `crates/sys` only. `tokio` depends on it already |
| `serde`, `toml`, `serde_json` | MIT or Apache-2.0 | Configuration file and API |
| `argon2` | MIT or Apache-2.0 | Argon2id, which PLAN.md requires for logins |

Backups are encrypted with `ring`, which PLAN.md names, not with `chacha20poly1305`.

## Consequence

The size effect of each crate is measured when it enters the program. Any other new crate needs a new question.
