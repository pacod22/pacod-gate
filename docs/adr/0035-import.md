# 0035: Import from Pi-hole and AdGuard Home

27 December 2026. Accepted.

## Decision

1. `pacod-gate import pihole <directory>` and `import adguard <AdGuardHome.yaml>` write a complete new configuration to the standard output and a report to the standard error. They activate nothing. The administrator reads both, then uses `check` and `apply`.
2. The import adds to the active configuration, and what somebody has chosen there stays. If there is none yet, it starts from the example, and the servers in that are replaced.
3. Whatever is not translated exactly is in the report, in one of two parts: "taken over, but not quite the same" and "not taken over", each with a reason. This includes settings that differ from a new installation and settings this version does not know. Of passwords and keys, only the name of the setting is shown.
4. Every entry is checked alone by the compiler, so one bad rule stops only itself.
5. A device can be in several groups of Pi-hole, here only in one. Each combination that occurs becomes a group of its own.
6. Pi-hole never forwards its own domain, `lan` unless changed. It becomes a local zone.
7. SQLite and YAML are read by small own readers (at most 16 MB and 8 MB), without a new dependency. They read what these two programs write, and refuse everything else with a reason. Both are fuzzed (`import`).

## Limits, and deviations from PLAN.md

- Pi-hole 6 only. Version 5 has another format; an update there comes first.
- The export must be unpacked before. The program reads no ZIP files.
- There is no page for it in the web UI.
- Leases and settings of DHCP: see ADR 0045. Those of AdGuard Home are only reported.
- Whoever starts the command reads the files with their own rights, usually as `root`, and without the sandbox. The readers contain no `unsafe` code. Only files from an own installation should be used.
- `apply` downloads all lists. If one no longer exists, it says which, and changes nothing.

## Comparison with the real programs

Pi-hole and AdGuard Home (images of December 2026) and one gateway for each, in a closed network with an own upstream and list server. 70 names with A and AAAA and 6 reverse names, from 11 clients, make 1,606 questions to each. The clients cover several groups, a switched-off group, no group, a network with an exception, a MAC address, and a MAC address inside a network of another group.

| | Different | Cause |
| --- | --- | --- |
| Pi-hole | 68 | An allowing list there counts more than a blocking regular expression (4). An own name with only an IPv4 address gets an IPv6 address from the upstream server there, and none here (40). Rules there also block own local names, here never (24, all from one client with an inverted expression) |
| AdGuard Home | 171 | An allowing list and own rules (18). A rewrite for `*.name` also counts for the name here (36). Rewrites below a forwarded domain, for devices without filtering (8). The missing IPv6 address of an alias (45). An own rule with an IPv4 address answers IPv6 with `::` there and with no data here (9). Reverse names of the documentation networks 192.0.2.0/24 and 198.51.100.0/24, which only this test uses: "does not exist" there, forwarded here (55) |

All causes except the last one are in the report of the import.

The comparison and a review found mistakes that the first tests had not shown. Aliases of aliases ended at the wrong address. Redirections inside local zones had no effect. `lan` was forwarded. Rewrites counted for devices without filtering. YouTube got the strict level instead of the moderate one. Reverse names of own hosts were missing. `*.name` with a target below `name` was refused as a circle. All are corrected and have tests.

Two changes outside the import follow from it: `check` warns about a redirection inside a local zone, and `||name^` may lead to `name`, which itself is then answered as usual.
