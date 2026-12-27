# pacod-gate
PLAN.md is the specification. Read the targets, the current phase and its gate before any change.

## Rules
- Work on one work package at a time. No work from later phases.
- Never weaken, skip or delete a test, limit or gate. If a gate fails, report the measured value and the cause.
- `unsafe` only in crates/sys, each block with a SAFETY comment. All other crates: #![forbid(unsafe_code)].
- No heap allocation, file access or regex before the table lookup on the DNS hot path.
- Every parser of external input has a size limit and a fuzz target.
- New dependency: state reason, licence and size effect, then ask.
- Write no code taken from Pi-hole.
- Never write private keys or passwords into the repository, tests included. Tests generate their own.
- Changes to sys, gateway, certificate authority, login or sandbox: stop and ask for a human review.

## Commands
- cargo xtask check           format, clippy with -D warnings, tests, cargo deny
- cargo xtask bench <phase>   measures the gate, writes bench/results/<phase>.json
- cargo xtask fuzz <target> <minutes>

## Done
Tests for the "done when" column exist and pass, `cargo xtask check` is clean, and docs/adr records every deviation from PLAN.md.
