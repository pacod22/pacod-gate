# 0020: Sandbox, users and services

27 December 2026. Accepted. **Needs a human review**: `crates/sys/src/sandbox.rs`, `signal.rs`, `user.rs`, `neighbour.rs`, and the places that call them.

## Users and files

The group of both users is `pacod-gate`. Everything is below `/var/lib/pacod-gate`.

| Path | Owner | Mode | Written by | Read by |
| --- | --- | --- | --- | --- |
| `.`, `current`, `lock` | `pacod-gate` | 0750 | `control` | both |
| `versions/`, `lists/` | `pacod-gate` | 0750 | `control` | both |
| `control/` | `pacod-gate` | 0700 | `control` | `control`, administrator |
| `log/`, `dns/` | `pacod-gate-dns` | 0750 | `dns` | both |

The program sets its own `umask` (027). If the administrator uses a command while `control` is not running, the command continues as the owner of the directory, so no file belongs to the administrator.

## What each process may do

| Process | Files (Landlock) | System calls (seccomp) |
| --- | --- | --- |
| `dns` | Reads `versions/`; writes `log/` and `dns/` | No programs, no new Unix sockets, no memory that can be executed |
| `control` | Reads what its user can read; writes its directory and the one for temporary files; starts only this program | May start programs |
| Child that loads a list | Reads certificates | Network, but no waiting for connections; no programs |
| Child that parses a list | None | Only files that are open already; no network |

A call that is not allowed fails with "operation not permitted". It does not end the process: a rare call that somebody forgot must not stop DNS.

## If the system lacks a protection

- `dns` starts, and `status` names what is missing. `control` starts only with `--allow-missing-protection`, and `status` names it too.
- Landlock is used from version 2 (Linux 5.19), because `control` moves files between directories. An older version counts as missing. Below version 6 (Linux 6.12), `status` says that only a part is protected.

## Deviations from PLAN.md

1. The two children for lists do not run under a user of their own. `control` would need the right to change to any user, which is worth more to an intruder than what it would protect. Instead, each child gives up all rights that it does not need, before it reads anything from outside.
2. The services of `dhcp` and `gateway` follow with those processes.

## Open

- The list of system calls for x86_64 has not been tested on a real kernel. The emulator used so far has neither Landlock nor seccomp. In CI, a missing protection is an error.
- `updates.ca_file` must be readable for the user `pacod-gate`.
- The tests in CI need Linux 6.12 or later for the complete protection. If the runners of GitHub have an older kernel, these tests fail there, and the runner has to change, not the test.

## Dependencies and size

`landlock` 0.4 and `seccompiler` 0.5 are named in PLAN.md and are used on Linux only. `landlock` brings `enumflags2` and `thiserror` (both MIT or Apache-2.0). The program for aarch64 has 3,150,240 bytes; before this work package it had 3,084,704.
