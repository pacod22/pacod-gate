# 0017: List updates and TLS

27 December 2026. Accepted.

## Decision

1. TLS uses `rustls` with `ring`, as in PLAN.md. Since version 0.23.48, `rustls` marks this provider as deprecated, with one reason: it has no post-quantum key exchange. It is still maintained. PLAN.md names this as the reason that could justify `aws-lc-rs` (0.78 MB larger). For public lists it does not matter; for encrypted DNS (phases 4 and 5) it is a decision for the owner.
2. Lists are loaded by a process of its own and parsed by another one. `control` reads only the cleaned result. Own users and the sandbox for both follow in 3.5.
3. The host of a provider is looked up at the upstream servers of the configuration, not at the system's. Its addresses are checked, not its name, so no DNS answer leads into the own network. `private = true` allows it for one list.
4. The trusted certificate authorities are those of the system, or `updates.ca_file`.
5. A list replaces its last good copy only if it is complete, contains at least one name, and differs by at most half of the names, added and removed together. Otherwise `pacod-gate update --confirm` is needed. The confirmation applies to all lists of that run.
6. The same content does not make a new version, also if the server does not say that nothing has changed.
7. Protected from lists: the update servers of Debian, Ubuntu and Alpine, the providers of the lists, and `updates.protected`. Such entries are left out and counted. Own rules can still block these names. Local zones are never touched by lists.
8. The schedule is in local time, with a random delay of up to an hour that stays the same while the process runs. After a failure, the next attempts follow after 15 minutes, then twice as long each time, at most 6 hours. A missed update runs at the next start.

## Not supported

Compressed transfer: the largest list in use has 18 MB and is loaded once a week.
