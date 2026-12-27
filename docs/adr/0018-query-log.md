# 0018: Query log

27 December 2026. Accepted.

## Decision

1. The workers write into a buffer of 512 KB; a thread of its own empties it every five seconds or when it is half full. Together with the buffer it is writing, this is the 1 MB of PLAN.md.
2. What a privacy level hides is left out before the buffer. `counters` and `off` create no files.
3. Files are named by hour in UTC. Each name and each client address stands once in a file. A query needs 21.7 bytes in the test, names included (limit: 40).
4. All files together have a maximum size (`log.max_mb`, 500 by default). One hour may use a sixteenth of it. After that, queries of this hour are only counted. So a flood needs many hours to push out older entries.
5. A file holds at most 100,000 names and 10,000 clients. Further ones appear as unknown.
6. If the disk is full, queries are counted as missing and the DNS server goes on.
7. Queries that are no proper questions, come from strangers or exceed the rate limit are not logged.
8. The most frequent names, blocked names and clients are counted by the writing thread, not by the workers, since the start of the process.
9. The log stores numbers of rules and lists as they were at that moment. After a change of the configuration, older entries can name a different rule.

## Open

Point 9: `explain` answers for the present. If the past matters, a version number has to go into each file.
