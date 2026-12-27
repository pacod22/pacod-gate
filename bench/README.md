# bench

Benchmark harness and `results/<phase>.json`. Filled by work package 0.2.

## Measured so far

27 December 2026, version for aarch64, in a container on a Mac. **Not the target device, so no gate has been passed by this.** Two threads, 1.5 million queries: 500,000 new names, 500,000 blocked, 500,000 from the cache.

| Lists | Upstream | `dns` idle | `dns` after 1.5 million queries | `control` while searching the log |
| --- | --- | --- | --- | --- |
| 1,037,372 names | UDP | 12,596 kB | 19,212 kB | 7,336 kB |
| 818,309 names | UDP | 10,880 kB | 17,492 kB | 7,328 kB |
| 818,309 names | DNS over TLS | 11,436 kB | 18,788 kB | 7,676 kB |

After work packages 4.1 to 4.3, with UDP and a signed zone in which each answer has to be verified:

| Lists | DNSSEC | Queries | `dns` idle | `dns` afterwards | New names per second |
| --- | --- | --- | --- | --- | --- |
| 1,037,372 names | off | 1.1 million | 13,516 kB | 20,612 kB | 90,367 |
| 1,037,372 names | on | 1.1 million | 13,912 kB | 21,280 kB | 35,688 |
| 818,309 names | on | 1.5 million | 12,204 kB | 19,584 kB | 24,875 |

PLAN.md assumes 867,805 names and allows 12 MB idle and 20 MB after 1.5 million queries. The largest list is above the idle target. It was not measured with DNS over TLS.

Stopping `control` at 20,000 queries per second lost none of 200,000 queries. Without a limit for the sender, 0.03 to 0.07 % of the queries were lost, because the sender was faster than the socket could be read.
