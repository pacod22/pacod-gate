# 0032: Speed before program size

27 December 2026. Accepted; decided by the user.

PLAN.md allows 6 MB for the static program with all roles. After single sign-on (6.2) it has 5,772,480 bytes on aarch64, with the web UI, DHCP and the URL gateway still to come.

## Decision

1. Speed comes first when it is in conflict with the size of the program. This is a deviation from the target of 6 MB in PLAN.md. The other targets stay.
2. Everything on the way of a DNS query is built with `opt-level = 3`: the own crates `pacod-gate`, `dns`, `policy`, `qlog`, `resolver`, `sys` and `wire`, and `bytes`, `memmap2`, `regex-automata`, `siphasher` and `tokio`. The rest keeps `opt-level = "s"`. Nothing is built with `z`.
3. The new limit is 10,000,000 bytes on each architecture. `cargo xtask package` fails above it. The program has 7,476,416 bytes on aarch64 and 8,541,936 on x86_64, so at least 1,458,064 are left for the web UI, DHCP and the URL gateway.

## Measured

aarch64 Linux in a container on a Mac, one DNS thread, medians of 5 rounds in alternating order, queries per second. The same program entered twice differed by at most 1.4 %.

| Setting | Stored | Blocked | New | Bytes |
| --- | --- | --- | --- | --- |
| All `s` (before) | 421,254 | 612,799 | 76,334 | 5,772,480 |
| **DNS way with 3** | **467,199** | **653,118** | **85,036** | **7,476,416** |
| All 3 | 479,026 | 637,227 | 85,453 | 8,262,848 |

Everything with 3 brings no gain that is certain. Memory of `dns` when idle with 818,309 names stays the same: 12,436 kB instead of 12,496, and with encrypted listeners 13,320 instead of 13,192.

With `z` for `control`, the configuration and their libraries, the sum of all sections was only 88,516 bytes smaller. With `z` for the crate `pacod-gate` too, stored answers were 12 % slower.

`panic = "abort"` is not used: an error in the program in one request would end the whole process.
