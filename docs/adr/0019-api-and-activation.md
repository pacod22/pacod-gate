# 0019: API, command line and activation

27 December 2026. Accepted.

## Decision

1. `dns` and `control` each have a Unix socket in a directory of their own: `dns/socket` and `control/socket` below the state directory. So work package 3.5 can give each directory to one user. `control/` has mode 0700, because whoever can use the API can change the configuration, and `dns` shares a group with `control`. `dns/` has mode 0750 and its socket 0660.
2. `dns` understands one JSON line per connection: activate a version, pause, state, explain, write the log, most frequent names. HTTP would bring more code into the process that is open to the network.
3. A new version is first offered to `dns`. Only when `dns` has loaded and accepted it does the link `current` change. If `dns` refuses, the version is removed. Without a proper answer it stays, because `dns` may use it. If `dns` is not running, the version becomes active and `dns` reads it at its next start.
4. `control` compares both versions at its start and every minute. This repairs a change that was interrupted between the two steps.
5. Policy, networks, rate limit and pauses are replaced together, so no answer mixes two versions. Other upstream servers empty the cache. `server.listen`, `server.workers` and `server.cache_mb` need a restart of `dns`; `apply` and `status` say so.
6. Commands use the API. If nobody listens on its socket, the command does the same work itself. Every other error is shown.
7. `explain` runs in `dns`, through the same code as a real query, and only notes each step. It counts as no query and is not logged, but it can fill the cache.
8. A pause turns blocking off. Local zones, own records and redirections stay, and with them the filtered search. Strict groups are paused only by name. A pause lasts a week at most and ends when `dns` restarts.
9. The log now names the version of the configuration behind each query. If this version is no longer kept, the number of the rule is shown without its text.
10. The live view keeps one connection open. The answer has one JSON value in each line.
11. Added to PLAN.md: `GET /v1/config` and `GET /v1/statistics`.

## Limits

| What | Limit |
| --- | --- |
| Connections to each socket | 16 |
| Message to `dns` | 4 KB |
| Address of a call | 4 KB |
| Configuration | 4 MB |
| Lines of one search | 10,000 |

## Dependencies

`hyper` is now also used as a server. This adds one small crate, `httpdate` (MIT or Apache-2.0).

## Not yet done

- Commands of later releases: `devices`, `leases`, `app-password`, `backup`, `restore`, `debug-report`, `ca`; in `status`, load, temperature and free space (PLAN.md: release 0.2).
- `explain <URL>` explains the host only. URL rules come with release 0.3.
- Who may use the sockets is decided by the users and file modes in ADR 0020. The API itself has no login yet; that follows with the web interface.
