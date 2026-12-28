# bench

`cargo xtask bench 4` measures all targets for DNS (`dns.py`), and `cargo xtask bench 8` delay and memory of the URL gateway (`gateway.py`). Both need Docker and a program in `dist/`, made with `cargo xtask package <target>` on Linux. The result is in `results/<phase>.json`. Nothing else should run on the machine meanwhile.

## All targets, measured with xtask

28 December 2026, aarch64, in a container with 2 processors on a Mac on which nothing else ran. **Not the target device, so no gate has been passed by this.** 867,805 made-up names. Two runs right after each other with the same program; `results/` has the second one.

| DNS | First run | Second run | Limit |
| --- | --- | --- | --- |
| Load and compile the list | 0.75 s | 0.81 s | at most 3 s |
| Peak while compiling | 25,376 kB | 25,568 kB | at most 65,536 kB |
| Policy on disk | 7,204,810 bytes | 7,204,810 bytes | at most 10,000,000 bytes |
| **Memory when idle** | **12,952 kB** | **14,956 kB** | at most 12,288 kB |
| of which private | 1,656 kB | 3,660 kB | at most 5,120 kB |
| Stored names per second | 372,780 | 366,025 | at least 120,000 |
| Blocked names per second | 327,080 | 324,222 | at least 120,000 |
| New names per second | 91,263 | 82,070 | at least 25,000 |
| One new name at a time | 41 µs | 56 µs | at most 150 µs |
| **Memory after 1.5 million new names** | 19,860 kB | **21,840 kB** | at most 20,480 kB |

- Memory when idle misses its limit in both runs. Most of it is the mapped list and program, which the kernel can drop.
- In the second run, 2 MB more private memory were in use from the start, and this puts the last value above its limit too. The cause is not known. Huge pages of the kernel were suspected, but in twelve starts with a small list there were none.

| URL gateway | First run | Second run | Limit |
| --- | --- | --- | --- |
| Extra delay, 95th percentile | 0.041 ms | 0.045 ms | at most 5 ms |
| Memory with 200 connections | 25,288 kB | 25,268 kB | at most 40,960 kB |
| Memory after a download of 1 GB | 25,404 kB | 25,392 kB | at most 40,960 kB |

## Measured before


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

## Gate of phase 5: all functions together cost at most 10 % throughput

27 December 2026, arm64 container on a Mac with 3 processors, one DNS thread, `dnsperf` in the same container. **Borderline, so still open.** It needs the target device.

The new program has encrypted servers, protection, alerts for a list, a receiver and the detection switched on; the old one is the program before phase 5. Second run, medians of 6 rounds of 3 seconds:

| Answers | Program | Queries per second | Change | CPU of `dns` per query |
| --- | --- | --- | --- | --- |
| stored | old | 406,592 | | 2,711 ns |
| stored | new | 370,529 | −8.9 % | 2,996 ns |
| stored | new, query log to syslog | 372,591 | −8.4 % | 3,041 ns |
| stored | new, `control` stopped | 368,699 | −9.3 % | 2,952 ns |
| blocked | old | 422,008 | | 3,081 ns |
| blocked | new | 436,445 | +3.4 % | 3,011 ns |
| blocked | new, query log to syslog | 383,609 | −9.1 % | 3,282 ns |
| blocked | new, `control` stopped | 413,366 | −2.0 % | 3,143 ns |

The first run (5 rounds of 5 seconds) was above the limit: for stored answers a mean of −17.1 %, and −5.7 % with the query log to syslog; medians −26 % and −16 %. The old program alone was between 175,899 and 371,117 there, so other load on the machine had a large part in it. Forwarded queries: +4.3 % and −5.1 % (means).

Cause: the cost is in `dns` itself, 9 to 12 % more CPU for each stored answer. `control` is not the cause: without it, the result is the same.

## Login and HTTPS (6.1)

27 December 2026, arm64 container on a Mac, not the target device. `control`, idle after 25 seconds:

| `control` | RSS | Private |
| --- | --- | --- |
| Before (5.4) | 2,852 kB | 116 kB |
| Without `server.api` | 3,264 kB | 144 kB |
| With `server.api` | 3,904 kB | 180 kB |
| After two logins | 4,344 kB | 216 kB |

The limit is 8 MB when idle. While a password is checked, the peak is 23,184 kB: Argon2id needs 19 MB for a moment, for one login at a time.

The program has 5,641,408 bytes (before: 5,379,264).

The budget for the program size that stood here is replaced by [0032](../docs/adr/0032-program-size.md): 10,000,000 bytes.

## Single sign-on (6.2)

27 December 2026, arm64 container on a Mac, not the target device. `control` with `server.api`, idle: 3,728 kB RSS, 184 kB private; after two logins 4,308 kB.

The program has 5,772,480 bytes (before: 5,641,408); the sum of all sections grew by 127,428 bytes, three times the target. The limit is no longer 6 MB, see below.

## Speed before size

27 December 2026. The settings and their effect are in [0032](../docs/adr/0032-program-size.md): about 11 % more stored and new names per second, 7 % more blocked ones.

- **The gate of phase 5 stays open.** It compares the program with and without the functions of phase 5. The new settings make both faster, so they do not count for it. The comparison has to be repeated with both programs built the same way, on the target device.
- **Idle memory of `dns` with the largest list is above the target of 12 MB:** 12,436 kB for 818,309 names, 13,320 kB with encrypted listeners. After 5.1 it was 12,100 and 12,796 kB. The new settings are not the cause.

## URL gateway: delay and memory (gate of phase 8)

27 December 2026, arm64 container on a Mac with 3 processors, while tests were running on the same machine. **Not the target device.** `bench/gateway.py` in the same container is client and server, both with HTTP/1.1; each request goes once directly to the server and once through the gateway, 20,000 times, over one connection each, with an answer of 2,000 bytes.

| Delay | Direct | Through the gateway | Extra | Allowed |
| --- | --- | --- | --- | --- |
| Median | 0.039 ms | 0.092 ms | 0.053 ms | |
| 95th percentile | 0.057 ms | 0.125 ms | 0.067 ms | 5 ms |
| 99th percentile | 0.083 ms | 0.185 ms | 0.101 ms | |

| `gateway` | RSS | Private | Allowed |
| --- | --- | --- | --- |
| Idle | 5,048 kB | 204 kB | |
| 200 open connections, 10,200 requests | 24,984 kB | 19,596 kB | 40 MB |
| and a download of 1 GB | 25,188 kB | 19,800 kB | 40 MB |
| and 8 downloads at once | 25,996 kB | 20,608 kB | 40 MB |
| After all connections have ended | 6,060 kB | 672 kB | |

Not measured: HTTP/2, and the first connection to a server, which also loads the revocation list.
