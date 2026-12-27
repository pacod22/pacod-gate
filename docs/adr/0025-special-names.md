# 0025: Special names

27 December 2026. Accepted.

## Decision

| Names | Answer | Setting in `[protection]` |
| --- | --- | --- |
| `use-application-dns.net` | Name does not exist | `firefox_canary` |
| `mask.icloud.com`, `mask-h2.icloud.com` | Name does not exist | `private_relay` |
| `resolver.arpa` and everything below | No data | none, see 3 |

1. They come before all other decisions, as PLAN.md demands, and also apply during a pause: they block nothing, they only say how this network wants to be used. Whoever does not want that switches the setting off. Both are on by default.
2. They count as local in the log and in the statistics.
3. `resolver.arpa` is always answered here. Another server would name itself, and devices would leave this network's filter. PLAN.md wants each entry to be switchable: with 5.1 a setting follows for whether the own encrypted server is announced. "Off" then means "no data".

## Consequences

- Firefox follows the special name only if the person has not chosen encrypted DNS in its settings.
- Apple devices show that Private Relay is not available in this network.
- `resolver.arpa` points to the own encrypted server as soon as work package 5.1 is done. Until then "no data" is the right answer: the network has none.
