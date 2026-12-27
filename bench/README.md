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

### Phase 5, work packages 5.2 and 5.6

CPU time of `dns` for each query, one thread, fixed rate, five rounds alternating between the program before phase 5 and the one with both work packages:

| Queries | Before | With 5.2 and 5.6 | Difference |
| --- | --- | --- | --- |
| From the cache | 8,123 ns | 8,290 ns | 2.1 % |
| Blocked | 8,226 ns | 8,280 ns | 0.7 % |
| New | 32,866 ns | 33,866 ns | 3.0 % |

The rounds differ by up to 10 % for the first two rows and by up to 20 % for new names, so the differences are not certain. 

With 5.1 too, against the program before phase 5: 6.8 % for answers from the cache, 2.8 % for blocked and 4.7 % for new names. The limit is not reached, but 5.3 to 5.5 have to share the rest. The gate of phase 5 allows 10 % for all functions together and stays open until all of them exist.

Memory of `dns` when idle with 818,309 names: 12,100 kB without encrypted listeners, as before 5.1, and 12,796 kB with all three. The program has 5,182,656 bytes (before: 4,854,880).

## Alerts (5.5)

Measured in a container on aarch64, idle after 40 seconds. Not the target device.

| `control` | RSS | Private | Threads |
| --- | --- | --- | --- |
| Before (5.1) | 2,548 kB | 76 kB | 2 |
| Without a receiver | 2,732 kB | 96 kB | 3 |
| With a receiver that gets the query log | 2,768 kB | 116 kB | 4 |

The program has 5,313,728 bytes (before: 5,182,656). `dns` has not changed.
