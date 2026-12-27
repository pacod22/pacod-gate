# 0039: Host status, system messages and debug report

27 December 2026. Accepted. **Needs a human review**: `crates/sys/src/disk.rs`, and the system call `statfs` that `crates/sys/src/sandbox.rs` now permits to `control`.

## Decision

1. `pacod-gate status`, `GET /v1/status`, `GET /metrics` and the page "Overview" show load, memory, temperature and free space of the machine. `control` reads them from `/proc` and `/sys/class/thermal`; the free space needs a system call, so it is in `crates/sys`. A value that the system does not tell is missing.
2. New problems, which also go to the receivers of alerts:

   | Kind | When | Level |
   | --- | --- | --- |
   | `disk` | less than 5 % and less than 1 GB free | warning |
   | `disk` | less than 50 MB free | error |
   | `memory` | less than 5 % available | warning |
   | `temperature` | the hottest sensor has 80 degrees Celsius or more | warning |

   The limits are fixed. Only the file system with the data counts.
3. `pacod-gate debug-report` and `POST /v1/debug-report` give a text for somebody who helps. The page "Overview" shows it before anybody can save it. Nothing sends it anywhere.
4. The report is built only from numbers and from words that stand in the program. A text from elsewhere is never cleaned, because a filter can miss something: it is compared with the known words, and shown as `…` if it is none of them. This applies to the configuration, to messages, and to what upstream servers and receivers have said.
5. Of a message, the report shows level and kind, not the text. A text can contain the name of a group, also one that the configuration does not contain any more.
6. Of the configuration, it shows the names of the settings, numbers, yes and no, fixed choices such as `block`, query types, ports of the own addresses, and how a server is reached (`tls://…`). Of tables such as `[[rule]]`, it shows the first 20 entries.
7. It needs the role administrator, but no new login: it shows less than the configuration, which has the same condition. It changes nothing, so the audit log has no entry.
8. It works without `control`, without a configuration, and if configuration or users cannot be read. It then says what cannot be read, without the reason, which could quote something.

## Deviations from PLAN.md

None.

## Limits

- The report contains how many queries there were, how many users of each role, and how many entries each table has.
- A temperature close to the limit can lead to several alerts, because a problem counts as over after 30 seconds.
