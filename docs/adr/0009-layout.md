# 0009: Additions to the repository layout

27 December 2026. Accepted.

## Decision

Added to the layout of PLAN.md: .cargo/config.toml, .github/workflows/ci.yml, .gitignore, Cargo.lock, LICENSE, rust-toolchain.toml and rustfmt.toml. Packages are named pacod-gate-<directory>; the program and its package are pacod-gate.

Also added: `crates/commands`, with the command line and the start of all processes except `dns`. It is a crate of its own because it is built for size and `crates/pacod-gate` for speed (0032).

## Consequence

Package names such as dns or config cannot be confused with foreign crates.
