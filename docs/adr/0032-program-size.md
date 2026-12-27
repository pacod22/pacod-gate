# 0032: Speed before program size

27 December 2026. Accepted; decided by the user.

PLAN.md allows 6 MB for the static program with all roles. After single sign-on (6.2) it has 5,772,480 bytes on aarch64, with the web UI, DHCP and the URL gateway still to come.

## Decision

1. The limit of 6 MB is raised. Speed comes first when the two are in conflict. This is a deviation from the targets in PLAN.md. The other targets stay.
2. The new limit follows from measurements of the build settings and is added here.
3. No part is built with `opt-level = "z"`.

## Measured before the decision

aarch64 Linux in a container, stored answers with one DNS thread, medians of 7 rounds in alternating order. The same program entered twice gave 423,386 and 420,444.

| Built with `z` | Sum of all sections | Queries per second | CPU of `dns` per query |
| --- | --- | --- | --- |
| Nothing | 5,747,114 | 415,858 | 2,775 ns |
| `control`, configuration and their libraries | 5,658,598 | 418,366 | 2,834 ns |
| Also the crate `pacod-gate` | 5,606,582 | 366,880 | 3,164 ns |

`panic = "abort"` would save more, but an error in the program in one request would then end the whole process. It is not used.
