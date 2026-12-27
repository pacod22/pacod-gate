# 0021: Encrypted upstream servers

27 December 2026. Accepted.

## Decision

1. `url = "tls://9.9.9.9"` is DNS over TLS, `url = "https://9.9.9.9/dns-query"` is DNS over HTTPS with HTTP/2, `url = "quic://9.9.9.9"` is DNS over QUIC. The address is always an IP address, because a name would have to be looked up without encryption. `name` is the name in the certificate; without it, the certificate must contain the IP address.
2. `ca` contains the certificate authority of an own server as PEM text. It is public, belongs to the version of the configuration, and needs no file rights in the sandbox. It replaces the authorities of the system for this server.
3. The authorities of the system are read once, before the sandbox. A new file of the system is used after a restart of `dns`.
4. A configuration with encrypted and plain main servers together is refused. Otherwise, whoever disturbs the encrypted server would get to read the questions. Servers of local zones stay plain.
5. The process has one connection for each server, shared by all threads. After 30 seconds without a query it is not used again.
6. If the connection is lost, the query is repeated once over a new one. It also counts as lost if nothing at all arrives for one second after a query.
7. A failed certificate or encryption puts the server last for 10 seconds at once; other failures do so after three in a row. Then `status` shows it, the metric `pacod_gate_upstream_up` is 0, and the journal gets one line, and another one when the server works again. Metrics name servers by position, not by address.
8. Queries are filled up to multiples of 128 bytes (RFC 8467) and carry no cookie and no random upper case.
9. Hosts of list providers are looked up through the same encrypted servers.

## Consequences

- A server that does not answer at all costs up to 2.5 seconds for the first queries.
- A wrong clock makes every certificate invalid. The exception for time servers follows in work package 4.3. Until then, such a device needs the right time before `dns` can answer.
- Post-quantum key exchange is open (ADR 0017).

## Dependencies and size

`h2` is named in PLAN.md. `bytes` and `http` are the types in its interface and were part of the program already, through `hyper`. New through `h2`: `fnv`, `futures-sink`, `slab`, `tokio-util`, `tracing`, `tracing-core` (MIT, some also Apache-2.0). The program for aarch64 has 3,412,384 bytes; before, it had 3,150,240.

`quinn` (work package 4.2) is named in PLAN.md. New through it: `quinn-proto`, `quinn-udp`, `rand_pcg`, `rustc-hash`, `lru-slab`, `tinyvec` and, only while building, `cfg_aliases`; other new entries in `Cargo.lock` belong to systems that are not used here. The program grows by 393,232 bytes to 3,805,616. PLAN.md expected 0.13 MB for QUIC. The limit is 6 MB.

## Not tested

The tests for QUIC look for queries without encryption only on TCP. On UDP, such a query would reach the QUIC server, which drops it without a word.
