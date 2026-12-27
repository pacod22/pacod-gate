# 0030: Login, sessions and roles

27 December 2026. Accepted. Needs a human review (CLAUDE.md: login).

## Decision

1. The API is in the network only with `server.api`, and only over HTTPS. The Unix socket stays, with the rights of the administrator. It has its own connections and threads, so a full network listener does not lock out the command line. A problem with the network API (address, certificate, damaged users) stops nothing else: `status` and alerts name it, and `control` tries again every 5 seconds. A damaged file with users lets nobody in.
2. There is no default password and no page for a first user. `pacod-gate user code <name> --role <role>` on the machine gives a code of 128 random bits that counts once, for 15 minutes. New users, lost passwords and lost phones all use this way.
3. A login needs name, password and the code of an app. The second factor cannot be turned off.
4. Passwords have 12 characters or more and are stored with Argon2id (19 MB, 2 rounds, 1 lane). One is calculated at a time, so strangers cannot fill the memory. Unknown users cost the same work and get the same answer.
5. After 5 failures there is a wait of 2 seconds, which doubles up to 5 minutes. It is counted by source (IPv6: the /64 network) and by user. No account is locked for good. Codes from the command line are counted only by source.
6. Sessions exist only in memory, by the hash of their secret. They end after 30 minutes without use, after 12 hours, with a new password or role, when the user is removed, and when `control` restarts. A live view of the log ends with its session.
7. The cookie has the prefix `__Host-` and is `Secure`, `HttpOnly` and `SameSite=Strict`.
8. A request is checked in this order: `Host`, origin, session, role, body. `Host` must be an address of the connection or a name in `server.api_names`. Changes need an `Origin` that names the same server.
9. Changes of users need a login not older than 5 minutes.
10. The role for each call stands in one `match` without a default case. A new call does not compile until somebody decides who may use it.

11. Limits: 64 connections, 16 of them for one address or IPv6 /64 network; 16 calls at a time, 8 of them live views; 4 logins with places of their own, so that calls cannot keep people out. A client that takes nothing of its answer for 30 seconds is cut off.

| Role | May |
| --- | --- |
| viewer | status, statistics, metrics, query log, findings, explain |
| operator | also pause, load lists, test alerts |
| administrator | also read and change the configuration, and users |

The configuration is only for administrators: it can contain addresses of webhooks, and whoever changes it decides where this gateway connects to.

## Certificate

If there is none, `control` makes one that nobody has signed, valid from 2026 to 2046 because the clock of a new device can be wrong. `user code` shows its fingerprint. An own certificate in `control/tls` replaces it, also while `control` runs. `dns` cannot read this directory.

## New dependencies

- `argon2` (RustCrypto, MIT or Apache-2.0): approved by the user.
- `rcgen` (MIT or Apache-2.0): named in PLAN.md; so far only in tests, now also in the program.

## Deviations and limits

- `server.api` is a list, not one address as in PLAN.md: a machine usually has IPv4 and IPv6.
- `control` now keeps the right to open ports below 1024 (`CAP_NET_BIND_SERVICE`), and so do the short-lived processes that it starts. Before, it had no such right.
- Somebody who knows a user name can delay logins of that user by up to 5 minutes at a time. Existing sessions and the command line are not affected.
- The secret of the second factor is stored readable for `control`, because it is needed to calculate the codes.
