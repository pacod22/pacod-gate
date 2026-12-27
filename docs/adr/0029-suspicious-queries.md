# 0029: Tunnels and invented domains

27 December 2026. Accepted. The condition "no alarm in one week of recorded normal traffic" is **open**.

## Decision

1. `control` finds suspicious clients in the query log. This costs `dns` nothing, and what the log level hides is not looked at. So it works only with `log.level = "full"`.
2. It counts for each client and domain in windows of ten minutes. A tunnel is: at least 200 different names below one domain, at least 70 % of all queries for a new name, and either 5,000 bytes in these names or at least 90 % unusual query types.
3. Invented domains are: at least 30 different domains that do not exist and whose first label looks like letters by chance (few vowels, many consonants in a row, or letters and digits mixed).
4. Each receiver of alerts is told once an hour for each client and domain. Nothing is blocked: a wrong alarm must not cut off a device.
5. `pacod-gate findings` looks through the whole log that is kept. `[detection]` switches both off or names exceptions.
6. The memory holds at most 50,000 names.

## Tested with the real programs

In a container without a network, with a client whose only way out was DNS through pacod-gate:

| Program | Used | Connected, but not used |
| --- | --- | --- |
| `iodine` 0.7.0 | found within a minute | found |
| `dnscat2` (42f8d78) | found within half a minute | found |

Without use, both ask about once a second. A finding then needs 200 seconds within one window, so it can take almost 400 seconds; in the tests it took up to 390.

## Deviation from PLAN.md

PLAN.md names entropy as a sign. Over all names of a domain, normal words reach nearly the same value as encoded data, so it does not separate them. The share of new names and the number of bytes do.

## Limits

- A slow tunnel with fewer than 200 names in ten minutes is not found. `iodine` without use can be that slow.
- Domains that malware makes of real words are not found.
- Without a list of all public suffixes, a domain below a suffix such as `github.io` counts together with its neighbours.
- Mail servers and virus scanners that look up many hashes or addresses can look like a tunnel. `detection.ignore` is for them.

## How to check a week

Use the gateway for a week with `log.level = "full"` and `log.days = 7` or more. Then `pacod-gate findings` must show nothing. If it does, the limits above need to change.
