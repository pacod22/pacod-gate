# 0009: Additions to the repository layout

27 December 2026. Accepted.

## Decision

Added to the layout of PLAN.md: .cargo/config.toml, .github/workflows/ci.yml, .gitignore, Cargo.lock, LICENSE, rust-toolchain.toml and rustfmt.toml. Packages are named pacod-gate-<directory>; the program and its package are pacod-gate.

## Consequence

Package names such as dns or config cannot be confused with foreign crates.
